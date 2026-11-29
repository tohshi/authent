// Package rebac defines relationship-based authorization schemas, tuples,
// and the types used by authent's tenant authorization APIs.
package rebac

import "github.com/tohshi/authent/internal/rebac"

// Schema definitions and the types used to build them.
type (
	Schema      = rebac.Schema
	Definition  = rebac.Definition
	TypeDef     = rebac.TypeDef
	RelationDef = rebac.RelationDef
	Rewrite     = rebac.Rewrite
	ParseError  = rebac.ParseError
	CaveatDef   = rebac.CaveatDef
	CaveatFunc  = rebac.CaveatFunc
	Param       = rebac.Param
	ParamType   = rebac.ParamType
)

// The parameter types a caveat accepts.
const (
	ParamString     = rebac.ParamString
	ParamInt        = rebac.ParamInt
	ParamBool       = rebac.ParamBool
	ParamTimestamp  = rebac.ParamTimestamp
	ParamDuration   = rebac.ParamDuration
	ParamStringList = rebac.ParamStringList
)

// NewSchema validates and compiles the definitions into a schema.
func NewSchema(defs ...Definition) (*Schema, error) { return rebac.NewSchema(defs...) }

// ParseSchema compiles a text schema using the named caveat functions.
func ParseSchema(src string, funcs map[string]CaveatFunc) (*Schema, error) {
	return rebac.ParseSchema(src, funcs)
}

// Type defines an object type and its relations.
func Type(name string, relations ...RelationDef) TypeDef { return rebac.Type(name, relations...) }

// Relation defines a relation and its rewrite.
func Relation(name string, rewrite Rewrite) RelationDef { return rebac.Relation(name, rewrite) }

// Direct selects the subjects of tuples, restricted to the allowed types.
func Direct(allowed ...string) Rewrite { return rebac.Direct(allowed...) }

// Computed selects the subjects of another relation on the same object.
func Computed(relation string) Rewrite { return rebac.Computed(relation) }

// TupleToUserset follows tupleset and evaluates computed on its targets.
func TupleToUserset(tupleset, computed string) Rewrite {
	return rebac.TupleToUserset(tupleset, computed)
}

// Union selects subjects in any of its children.
func Union(children ...Rewrite) Rewrite { return rebac.Union(children...) }

// Intersection selects subjects in all of its children.
func Intersection(children ...Rewrite) Rewrite { return rebac.Intersection(children...) }

// Exclusion selects subjects in base that are absent from subtract.
func Exclusion(base, subtract Rewrite) Rewrite { return rebac.Exclusion(base, subtract) }

// Caveat defines a condition that a relation can require on its tuples.
func Caveat(name string, fn CaveatFunc, params ...Param) CaveatDef {
	return rebac.Caveat(name, fn, params...)
}

// Types used to describe relationships, queries, and their results.
type (
	Object              = rebac.Object
	Subject             = rebac.Subject
	Tuple               = rebac.Tuple
	TupleCaveat         = rebac.TupleCaveat
	Revision            = rebac.Revision
	QueryOption         = rebac.QueryOption
	Change              = rebac.Change
	ChangeOp            = rebac.ChangeOp
	CheckItem           = rebac.CheckItem
	CheckResult         = rebac.CheckResult
	SubjectSet          = rebac.SubjectSet
	UsersetTree         = rebac.UsersetTree
	TreeOp              = rebac.TreeOp
	MissingContextError = rebac.MissingContextError
)

const (
	Wildcard               = rebac.Wildcard
	MaxIDLength            = rebac.MaxIDLength
	MaxCaveatContextLength = rebac.MaxCaveatContextLength
	ChangeWrite            = rebac.ChangeWrite
	ChangeDelete           = rebac.ChangeDelete
	TreeLeaf               = rebac.TreeLeaf
	TreeUnion              = rebac.TreeUnion
	TreeIntersection       = rebac.TreeIntersection
	TreeExclusion          = rebac.TreeExclusion
)

// Schema, tuple, and evaluation errors.
var (
	ErrInvalidSchema     = rebac.ErrInvalidSchema
	ErrInvalidTuple      = rebac.ErrInvalidTuple
	ErrUnknownRelation   = rebac.ErrUnknownRelation
	ErrSubjectNotAllowed = rebac.ErrSubjectNotAllowed
	ErrTooComplex        = rebac.ErrTooComplex
	ErrFutureRevision    = rebac.ErrFutureRevision
	ErrRevisionExpired   = rebac.ErrRevisionExpired
	ErrMissingContext    = rebac.ErrMissingContext
	ErrExclusionCycle    = rebac.ErrExclusionCycle
)

// Obj returns an object reference.
func Obj(typ, id string) Object { return rebac.Obj(typ, id) }

// Sub returns a subject that represents a single object.
func Sub(typ, id string) Subject { return rebac.Sub(typ, id) }

// Userset returns a subject that refers to a relation on an object.
func Userset(typ, id, relation string) Subject { return rebac.Userset(typ, id, relation) }

// AllOf returns the wildcard subject for typ.
func AllOf(typ string) Subject { return rebac.AllOf(typ) }

// ParseObject parses a type:id reference.
func ParseObject(s string) (Object, error) { return rebac.ParseObject(s) }

// ParseSubject parses a type:id or type:id#relation reference.
func ParseSubject(s string) (Subject, error) { return rebac.ParseSubject(s) }

// ParseTuple parses an object#relation@subject tuple with an optional caveat.
func ParseTuple(s string) (Tuple, error) { return rebac.ParseTuple(s) }

// MustParseTuple parses a tuple and panics if it is invalid.
func MustParseTuple(s string) Tuple { return rebac.MustParseTuple(s) }

// ParseRevision parses the decimal form returned by Revision.String.
func ParseRevision(s string) (Revision, error) { return rebac.ParseRevision(s) }

// AtLeast requires the tenant's store to have reached rev before it answers
// the query. Use a revision from the same tenant.
func AtLeast(rev Revision) QueryOption { return rebac.AtLeast(rev) }

// WithContext supplies values for caveat parameters. A tuple's stored
// values take precedence.
func WithContext(values map[string]any) QueryOption { return rebac.WithContext(values) }
