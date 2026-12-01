package saml

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"strings"
)

// Limits of the documents that parse accepts. SAML responses with many
// attributes stay far below them.
const (
	// MaxDocumentSize is the largest document, in bytes.
	MaxDocumentSize = 512 << 10
	maxDepth        = 32
	maxElements     = 10000
	maxAttributes   = 64
	// maxNamespaces bounds the namespace declarations of a document, and
	// so the cost of resolving and canonicalizing names.
	maxNamespaces = 256
)

const nsXML = "http://www.w3.org/XML/1998/namespace"

// element is an element of a parsed document. Unlike encoding/xml's
// tokens, it keeps both the prefixes as written and the namespaces they
// resolve to, which canonicalization needs.
type element struct {
	Prefix, Local string
	// Space is the namespace of the element's name.
	Space string
	// NS are the namespace declarations of the element, by prefix, ""
	// for the default namespace.
	NS []nsDecl
	// Attrs are the attributes other than namespace declarations.
	Attrs    []attr
	Children []node
	Parent   *element
	// scope maps the prefixes in scope to their namespaces. Elements
	// without declarations share their parent's.
	scope map[string]string
}

type nsDecl struct{ Prefix, URI string }

type attr struct {
	Prefix, Local, Space, Value string
}

// node is an *element or a text.
type node any

// text is character data, with CDATA sections merged in.
type text string

// is reports whether e is the element local in namespace space.
func (e *element) is(space, local string) bool {
	return e.Space == space && e.Local == local
}

// attr returns the value of the attribute without namespace named name.
func (e *element) attr(name string) (string, bool) {
	for _, a := range e.Attrs {
		if a.Space == "" && a.Local == name {
			return a.Value, true
		}
	}
	return "", false
}

// elements returns the child elements of e.
func (e *element) elements() []*element {
	var out []*element
	for _, c := range e.Children {
		if c, ok := c.(*element); ok {
			out = append(out, c)
		}
	}
	return out
}

// children returns the child elements of e named local in space.
func (e *element) children(space, local string) []*element {
	var out []*element
	for _, c := range e.elements() {
		if c.is(space, local) {
			out = append(out, c)
		}
	}
	return out
}

// text returns the character data of e, which must have no child
// elements. Comments are not part of it: a comment splits no value.
func (e *element) text() (string, error) {
	var b strings.Builder
	for _, c := range e.Children {
		switch c := c.(type) {
		case text:
			b.WriteString(string(c))
		default:
			return "", fmt.Errorf("element %s has child elements", e.Local)
		}
	}
	return b.String(), nil
}

// lookup returns the namespace that prefix denotes at e.
func (e *element) lookup(prefix string) (string, bool) {
	switch uri, ok := e.scope[prefix]; {
	case prefix == "xml":
		return nsXML, true
	case ok:
		return uri, true
	case prefix == "":
		return "", true
	}
	return "", false
}

// parse parses a document strictly: it rejects document type
// declarations, and so every entity but the predefined ones, processing
// instructions other than the XML declaration, undeclared prefixes,
// duplicate attributes and duplicate ID attributes, and documents that
// exceed the limits.
func parse(data []byte) (*element, error) {
	if len(data) > MaxDocumentSize {
		return nil, fmt.Errorf("document is larger than %d bytes", MaxDocumentSize)
	}
	d := xml.NewDecoder(bytes.NewReader(data))
	d.Strict = true
	var (
		root, cur *element
		count     int
		depth     int
		first     = true
		ids       = map[string]bool{}
		decls     int
	)
	for {
		tok, err := d.RawToken()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		isFirst := first
		first = false
		switch tok := tok.(type) {
		case xml.StartElement:
			if cur == nil && root != nil {
				return nil, errors.New("more than one root element")
			}
			if depth++; depth > maxDepth {
				return nil, errors.New("document is nested too deeply")
			}
			if count++; count > maxElements {
				return nil, errors.New("document has too many elements")
			}
			e, err := newElement(tok, cur, ids)
			if err != nil {
				return nil, err
			}
			if decls += len(e.NS); decls > maxNamespaces {
				return nil, errors.New("document has too many namespace declarations")
			}
			if cur == nil {
				root = e
			} else {
				cur.Children = append(cur.Children, e)
			}
			cur = e
		case xml.EndElement:
			// RawToken does not match end tags with start tags.
			if cur == nil || tok.Name.Space != cur.Prefix || tok.Name.Local != cur.Local {
				return nil, errors.New("mismatched end tag")
			}
			cur, depth = cur.Parent, depth-1
		case xml.CharData:
			if cur == nil {
				if len(bytes.Trim(tok, " \t\r\n")) != 0 {
					return nil, errors.New("character data outside the root element")
				}
				continue
			}
			if n := len(cur.Children); n > 0 {
				if t, ok := cur.Children[n-1].(text); ok {
					cur.Children[n-1] = t + text(tok)
					continue
				}
			}
			cur.Children = append(cur.Children, text(tok))
		case xml.Comment:
			// Canonicalization without comments drops them.
		case xml.ProcInst:
			if !isFirst || tok.Target != "xml" {
				return nil, errors.New("processing instruction")
			}
		case xml.Directive:
			return nil, errors.New("document type declarations are not allowed")
		default:
			return nil, fmt.Errorf("unexpected token %T", tok)
		}
	}
	if root == nil || cur != nil {
		return nil, errors.New("incomplete document")
	}
	return root, nil
}

func newElement(tok xml.StartElement, parent *element, ids map[string]bool) (*element, error) {
	e := &element{Prefix: tok.Name.Space, Local: tok.Name.Local, Parent: parent}
	if !validName(e.Local) {
		return nil, fmt.Errorf("invalid element name %q", e.Local)
	}
	if len(tok.Attr) > maxAttributes {
		return nil, errors.New("element has too many attributes")
	}
	seen := map[[2]string]bool{}
	for _, a := range tok.Attr {
		if !validName(a.Name.Local) {
			return nil, fmt.Errorf("invalid attribute name %q", a.Name.Local)
		}
		raw := [2]string{a.Name.Space, a.Name.Local}
		if seen[raw] {
			return nil, fmt.Errorf("duplicate attribute %q", a.Name.Local)
		}
		seen[raw] = true
		switch {
		case a.Name.Space == "" && a.Name.Local == "xmlns":
			e.NS = append(e.NS, nsDecl{"", a.Value})
		case a.Name.Space == "xmlns":
			if a.Value == "" || a.Name.Local == "xmlns" || (a.Name.Local == "xml") != (a.Value == nsXML) {
				return nil, fmt.Errorf("invalid declaration of prefix %q", a.Name.Local)
			}
			e.NS = append(e.NS, nsDecl{a.Name.Local, a.Value})
		default:
			// encoding/xml leaves out attribute-value normalization and
			// so cannot tell a literal tab or line end from a character
			// reference. Serializers write references, which keep the
			// value; a literal one, which normalization turns into a
			// space, fails verification instead.
			v := a.Value
			e.Attrs = append(e.Attrs, attr{Prefix: a.Name.Space, Local: a.Name.Local, Value: v})
		}
	}
	if parent != nil {
		e.scope = parent.scope
	}
	if len(e.NS) > 0 {
		e.scope = maps.Clone(e.scope)
		if e.scope == nil {
			e.scope = map[string]string{}
		}
		for _, d := range e.NS {
			e.scope[d.Prefix] = d.URI
		}
	}
	var ok bool
	if e.Space, ok = e.lookup(e.Prefix); !ok {
		return nil, fmt.Errorf("undeclared prefix %q", e.Prefix)
	}
	expanded := map[[2]string]bool{}
	for i := range e.Attrs {
		a := &e.Attrs[i]
		if a.Prefix != "" {
			if a.Space, ok = e.lookup(a.Prefix); !ok {
				return nil, fmt.Errorf("undeclared prefix %q", a.Prefix)
			}
		}
		name := [2]string{a.Space, a.Local}
		if expanded[name] {
			return nil, fmt.Errorf("duplicate attribute %q", a.Local)
		}
		expanded[name] = true
		if a.Space == "" && a.Local == "ID" {
			if ids[a.Value] {
				return nil, fmt.Errorf("duplicate ID %q", a.Value)
			}
			ids[a.Value] = true
		}
	}
	return e, nil
}

// validName reports whether a raw name of encoding/xml is a namespace
// well-formed name: encoding/xml splits a name at its first colon, so a
// local part with a colon had several.
func validName(local string) bool {
	return local != "" && !strings.Contains(local, ":")
}
