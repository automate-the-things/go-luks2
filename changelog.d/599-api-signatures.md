### Added

- **The exported-API gate sees signatures, field types, constant values and aliased types (#599).**
  The listings in `test/tools/apidump/surface/` now record, one line per fact,
  each function and method signature (parameter and result types, variadic,
  type parameters, pointer or value receiver), each exported field with its
  type and tag, embedded fields, interface method signatures, the underlying
  type of other named types, each variable's type, each constant's type and
  value, and whether a struct has unexported fields. For an exported alias of
  a type in this module, the target's exported fields and methods (promoted
  ones included) are recorded under the alias's name. `make api-diff` now
  fails on a changed parameter, result, field type or tag, constant value, or
  member of an aliased type, not only on a removed name; renaming a parameter
  or moving a declaration between files does not fail. An exported
  declaration the tool cannot describe is an error.
