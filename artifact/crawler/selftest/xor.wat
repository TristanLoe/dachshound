;; In place: byte ^= key for len bytes at off.
(module
  (memory (export "memory") 1)
  (func (export "xor") (param $off i32) (param $len i32) (param $key i32)
    (local $i i32)
    (block $end (loop $l
      (br_if $end (i32.ge_u (local.get $i) (local.get $len)))
      (i32.store8 (i32.add (local.get $off) (local.get $i))
        (i32.xor (i32.load8_u (i32.add (local.get $off) (local.get $i))) (local.get $key)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $l)))))
