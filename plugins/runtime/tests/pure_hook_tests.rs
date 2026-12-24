use sha2::{Digest, Sha256};
use tera_rrj_plugins::pure_hook::{PureHook, PureHookError};

fn approved(wat: &str) -> Result<PureHook, PureHookError> {
    let bytes = wat::parse_str(wat).unwrap();
    PureHook::compile(&bytes, &Sha256::digest(&bytes).into())
}

#[test]
fn executes_real_hook_with_fresh_guest_state() {
    let hook = approved(
        r#"(module
            (global $counter (mut i32) (i32.const 0))
            (func (export "hook") (param i32) (result i32)
              global.get $counter i32.const 1 i32.add global.set $counter
              local.get 0 global.get $counter i32.add))"#,
    )
    .unwrap();
    assert_eq!(hook.invoke(41, 1_000), Ok(42));
    assert_eq!(hook.invoke(10, 1_000), Ok(11));
}

#[test]
fn requires_approved_binary_and_denies_all_host_imports() {
    let bytes =
        wat::parse_str(r#"(module (func (export "hook") (param i32) (result i32) local.get 0))"#)
            .unwrap();
    assert!(matches!(
        PureHook::compile(&bytes, &[0; 32]),
        Err(PureHookError::UnapprovedArtifact)
    ));
    assert!(matches!(
        approved(r#"(module (import "test" "clock" (func)))"#),
        Err(PureHookError::HostImportsDenied)
    ));
}

#[test]
fn denies_start_and_wrong_export() {
    assert!(matches!(
        approved(r#"(module (func $init) (start $init))"#),
        Err(PureHookError::InvalidModule)
    ));
    let wrong = approved(r#"(module (func (export "hook") (result i32) i32.const 0))"#).unwrap();
    assert_eq!(wrong.invoke(0, 1000), Err(PureHookError::InvalidHookExport));
}

#[test]
fn rejects_over_budget_memory_and_metered_arithmetic() {
    let memory = approved(
        r#"(module (memory 33)
        (func (export "hook") (param i32) (result i32) local.get 0))"#,
    )
    .unwrap();
    assert_eq!(
        memory.invoke(1, 1_000),
        Err(PureHookError::InstantiationDenied)
    );
    let hook = approved(
        r#"(module
        (func (export "hook") (param i32) (result i32)
          (local i32)
          (loop $sum
            local.get 1 local.get 0 i32.add local.set 1
            local.get 0 i32.const 1 i32.sub local.tee 0 br_if $sum)
          local.get 1))"#,
    )
    .unwrap();
    assert_eq!(hook.invoke(100, 10_000), Ok(5050));
    assert_eq!(hook.invoke(100, 20), Err(PureHookError::FuelExhausted));
    assert_eq!(hook.invoke(100, 250_001), Err(PureHookError::InvalidFuel));
}
