(module (memory (export "memory") 1 1024) (func (export "run") (result i32) (loop $forever br $forever) i32.const 0))
