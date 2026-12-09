(module (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32))) (memory (export "memory") 1 1024) (func (export "run") (result i32) i32.const 0))
