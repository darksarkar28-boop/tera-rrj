# Restricted WebAssembly hooks

`PureHook` executes an approved binary module using [Wasmi](https://github.com/wasmi-labs/wasmi).
The operator or a trusted artifact service supplies the approved SHA-256 pin;
an upload request or stored manifest does not confer approval.

Only the `hook(i32) -> i32` export is called. There are no imports, WASI,
host functions, or module start functions. Every invocation starts with a
fresh store and bounded memory, tables, recursion and instruction fuel.
Fuel is not a wall-clock deadline. This component is intentionally not
connected to the public marketplace route. Signed artifact approval, R22
authorization, worker deadlines/isolation, and cold-start performance
evidence are still needed before exposing it to tenants.
