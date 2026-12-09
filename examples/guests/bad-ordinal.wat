(module
  (import "cairnrun_v1" "input_read" (func $input_read (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1 4)
  (func (export "run") (result i32)
    (call $input_read (i32.const 5) (i32.const 0) (i32.const 0) (i32.const 5))))
