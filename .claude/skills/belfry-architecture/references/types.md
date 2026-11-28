# Types, edges and errors

Part of `belfry-architecture`, adapted from kronk's `references/types.md`
(Apache License 2.0). Its SKILL.md holds the layers and the import rules.
This file covers the edges (HTTP, MCP, the sentinel protocol), enums,
constructors and errors.

## Type choices (authoring only)

When writing code interactively, the user chooses new types: wire and config
field types, pointer or value, `omitzero` or `omitempty`, the spelling on the
wire. Suggest an existing type first (a type set, a type in the same
package, a `business/wire` type), and state the concrete types before you
commit. Reviewers don't gate on this; they report type problems as findings.

## The edges

Follow the neighbouring endpoint. The shapes below describe what belfry
expects, not a template to force onto old code.

- **Console and JSON API** (`app/belfry/<x>app`): request and response
  structs live in the app package. A handler decodes the request, validates
  it (a `Validate` method on the struct), calls one bus function, and
  encodes the answer. A validation failure is a 400 that says what to fix.
  Bodies are capped with `http.MaxBytesReader`.
- **MCP tools** (`app/belfry/mcpapp`): each tool's input and output are
  structs in the app package, converted to and from bus types by named
  helpers (`toBus<Thing>`, `toApp<Thing>`), never by hand inline. **Here:**
  a field that carries something a sentinel observed (a network name, a log
  line, an access point's name) is marked as observed data in the tool's
  output ([`docs/08`](../../../../docs/08-claude-and-mcp.md),
  [`docs/12`](../../../../docs/12-threat-model-and-privacy.md)).
- **The sentinel protocol** (`business/wire`): the only types both binaries
  import. **Here:** the protocol is versioned
  ([`docs/05`](../../../../docs/05-sentinel-protocol.md), "Versions"). A
  field is added, never renamed or retyped. A removal waits until no
  supported sentinel version sends or expects it. Every wire change has a
  round-trip test, and a test that decodes what the previous version sent.
- Response types may hold type sets (their `MarshalText` is the wire form).
  They must not hold stores, channels, or structs that carry a mutex.

## JSON

New code may use `encoding/json/v2`, as `use-modern-go` says, but **one
package uses one of v1 and v2, not both**: the tag options mean different
things (`omitempty` especially). **Here:** pick v1 or v2 for
`business/wire` once, with its first type, and say which in its package
comment. A sentinel in a cupboard runs an older build for weeks, so the
bytes on the wire must not change because a package changed JSON versions.
Moving `business/wire` from one to the other is a protocol change.

On tags: use `omitzero` for `time.Time`, `time.Duration` and struct fields,
which `omitempty` never omits. Keep `omitempty` where a client depends on
absent and zero meaning different things.

## Type sets (enums)

New exported enumerations are type sets, normally in `<topic>_types.go`.

```go
// Stance is what a sentinel is doing right now. Its zero value is unset,
// distinct from StancePassive.
type Stance struct{ value string }

var stances = make(map[string]Stance)

var (
	// StancePassive is the default: listen and report, change nothing.
	StancePassive = newStance("passive")
	// ...
)

func newStance(value string) Stance {
	s := Stance{value: value}
	stances[value] = s
	return s
}

func (s Stance) String() string                  { return s.value }
func (s Stance) Equal(other Stance) bool         { return s == other }
func (s Stance) IsZero() bool                    { return s.value == "" }
func (s Stance) MarshalText() ([]byte, error)    { return []byte(s.value), nil }
func (s *Stance) UnmarshalText(data []byte) error { /* ParseStance, assign */ }

func ParseStance(value string) (Stance, error) { /* registry lookup, error on unknown */ }
func MustParseStance(value string) Stance      { /* panic on error */ }
```

- The value is struct-wrapped and unexported, so callers can't build an
  unregistered value. Only the unexported `new<T>` fills the registry.
- The type's doc comment says what the zero value means (unset, or a named
  "unknown" member). `IsZero` must agree with it.
- Value receivers are named by the type's initials. Use pointer receivers
  only where the method must mutate (`Unmarshal*`).
- `Parse<T>` is the constructor from outside input. `MustParse<T>` is for
  literals known to be good (tests, package variables, fixed tables). There
  is no `New<T>` for type sets.
- In new code, compare with `Equal`, `==`, or a switch on the exported
  members, never `String()` against a literal.
- A test parses every member back from its string, so a member added
  without registering it fails.

## Constructors and options

- Configuration is a struct with the zero value meaning "the default". A
  new setting is a field, not a new constructor parameter.
- Use a pointer only when the zero value is meaningful and "not set" must be
  told apart from it. Build it with `new(v)` (Go 1.26), not `x := v; &x`.
- No type aliases for convenience inside the module.

## Errors (MUST)

- The owning package declares its sentinels: `var ErrX = errors.New("...")`,
  documented. Callers match with `errors.Is` or `errors.AsType[T]`, never by
  message.
- Wrap with context and `%w` at each layer
  (`fmt.Errorf("enrol %s: %w", name, err)`). A second cause is joined with a
  second `%w`, not flattened with `%v`.
- **One mapping at the HTTP edge**, in `app/sdk`: validation is 400, not
  signed in is 401, not allowed (a role, a site the person is not a member
  of) is 403, missing is 404, a conflict (a code already used, an approval
  already given) is 409, rate-limited is 429, and `context.Canceled` and
  `DeadlineExceeded` are kept as they are. An unmapped error is a 500.
- A sentence that reaches a person says what to do about it and never names
  a Go package.

## Conformance checklist

- [ ] The endpoint follows its neighbour: a struct with `Validate`, one bus
      call, a named conversion helper.
- [ ] Observed fields in MCP output are marked as observed data.
- [ ] A wire change only adds, and has a round-trip test and a
      previous-version test.
- [ ] `business/wire` uses one JSON version, named in its package comment.
- [ ] New exported enums are type sets, with the full method set,
      `Parse`/`MustParse`, a documented zero value, initials receivers, and a
      parse test.
- [ ] New settings are fields; pointers only when unset differs from zero,
      built with `new(v)`.
- [ ] New errors a client can trigger are mapped in `app/sdk`; errors are
      wrapped with `%w` and matched with `errors.Is` or `errors.AsType`.
