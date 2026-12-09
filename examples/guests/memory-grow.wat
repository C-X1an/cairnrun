(module
  (memory (export "memory") 1 200)
  (func (export "run") (result i32)
    (if (i32.eq (memory.grow (i32.const 100)) (i32.const -1))
      (then (return (i32.const -7))))
    (i32.const 0)))
