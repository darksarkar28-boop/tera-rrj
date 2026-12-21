//! Executes an explicitly approved, import-free integer hook with Wasmi.
use sha2::{Digest, Sha256};
use wasmi::{
    Config, EnforcedLimits, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder,
    TrapCode,
};

const MAX_MODULE_BYTES: usize = 128 * 1024;
const MAX_MEMORY_BYTES: usize = 2 * 1024 * 1024;
const MAX_FUEL: u64 = 250_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PureHookError {
    InvalidBinary,
    UnapprovedArtifact,
    InvalidFuel,
    HostImportsDenied,
    InvalidModule,
    InstantiationDenied,
    InvalidHookExport,
    FuelExhausted,
    GuestTrap,
}

impl std::fmt::Display for PureHookError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for PureHookError {}

/// A module pinned by a trusted caller, not by a guest or a public manifest.
pub struct PureHook {
    engine: Engine,
    module: Module,
}

impl PureHook {
    pub fn compile(bytes: &[u8], approved_sha256: &[u8; 32]) -> Result<Self, PureHookError> {
        if bytes.len() > MAX_MODULE_BYTES || !bytes.starts_with(b"\0asm\x01\0\0\0") {
            return Err(PureHookError::InvalidBinary);
        }
        let observed: [u8; 32] = Sha256::digest(bytes).into();
        if &observed != approved_sha256 {
            return Err(PureHookError::UnapprovedArtifact);
        }
        let mut config = Config::default();
        config
            .consume_fuel(true)
            .enforced_limits(EnforcedLimits::strict())
            .allow_start_fn(false)
            .ignore_custom_sections(true)
            .set_max_recursion_depth(32)
            .set_max_stack_height(64 * 1024)
            .set_max_cached_stacks(0)
            .wasm_multi_memory(false)
            .floats(false);
        let engine = Engine::new(&config);
        let module = Module::new(&engine, bytes).map_err(|_| PureHookError::InvalidModule)?;
        if module.imports().next().is_some() {
            return Err(PureHookError::HostImportsDenied);
        }
        Ok(Self { engine, module })
    }

    /// Accept only the fixed `hook(i32) -> i32` ABI. Each invocation uses a
    /// fresh store and linker with no WASI or host functions registered.
    pub fn invoke(&self, input: i32, fuel: u64) -> Result<i32, PureHookError> {
        if !(1..=MAX_FUEL).contains(&fuel) {
            return Err(PureHookError::InvalidFuel);
        }
        let limits = StoreLimitsBuilder::new()
            .memory_size(MAX_MEMORY_BYTES)
            .memories(1)
            .tables(1)
            .table_elements(128)
            .instances(1)
            .trap_on_grow_failure(true)
            .build();
        let mut store = Store::new(&self.engine, limits);
        store.limiter(|limits: &mut StoreLimits| limits);
        store
            .set_fuel(fuel)
            .map_err(|_| PureHookError::InvalidFuel)?;
        let linker = Linker::new(&self.engine);
        let instance = linker
            .instantiate_and_start(&mut store, &self.module)
            .map_err(|_| PureHookError::InstantiationDenied)?;
        let hook = instance
            .get_typed_func::<i32, i32>(&store, "hook")
            .map_err(|_| PureHookError::InvalidHookExport)?;
        hook.call(&mut store, input).map_err(|error| {
            if error.as_trap_code() == Some(TrapCode::OutOfFuel) {
                PureHookError::FuelExhausted
            } else {
                PureHookError::GuestTrap
            }
        })
    }
}
