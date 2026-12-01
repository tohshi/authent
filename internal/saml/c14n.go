package saml

import (
	"bytes"
	"errors"
	"maps"
	"slices"
	"strings"
)

// canonicalize returns the Exclusive XML Canonicalization 1.0, without
// comments, of the subtree of e, leaving out the subtree of skip (an
// enveloped signature). inclusive is the InclusiveNamespaces PrefixList,
// in which "#default" stands for the default namespace.
//
// The canonical form spells out every name, namespace and value of the
// subtree unambiguously, so a digest of it covers everything that the
// caller reads from the subtree.
//
// A namespace declaration is repeated on every element that uses it
// below one that does not, so the canonical form of a document can be
// much larger than the document. It fails beyond maxCanonicalSize.
func canonicalize(e, skip *element, inclusive []string) ([]byte, error) {
	var b bytes.Buffer
	if !c14n(&b, e, skip, map[string]string{"": ""}, inclusive) {
		return nil, errors.New("the canonical form is too large")
	}
	return b.Bytes(), nil
}

// maxCanonicalSize bounds a canonical form. Repeated declarations make
// that of a SAML response up to about twice its size.
const maxCanonicalSize = 4 * MaxDocumentSize

// c14n writes e, given the namespaces that output ancestors rendered. It
// returns false once the output exceeds maxCanonicalSize.
func c14n(b *bytes.Buffer, e, skip *element, rendered map[string]string, inclusive []string) bool {
	// Exclusive canonicalization renders the namespaces that the element
	// visibly utilizes, and those of the PrefixList as inclusive
	// canonicalization does, unless an output ancestor rendered the same.
	prefixes := []string{e.Prefix}
	for _, a := range e.Attrs {
		if a.Prefix != "" {
			prefixes = append(prefixes, a.Prefix)
		}
	}
	for _, p := range inclusive {
		if p == prefixDefault {
			p = ""
		}
		prefixes = append(prefixes, p)
	}
	slices.Sort(prefixes)
	prefixes = slices.Compact(prefixes)

	b.WriteByte('<')
	writeQName(b, e.Prefix, e.Local)
	own, cloned := rendered, false
	for _, p := range prefixes {
		if p == "xml" {
			continue
		}
		uri, ok := e.lookup(p)
		if !ok {
			// A PrefixList entry not in scope.
			continue
		}
		if r, ok := rendered[p]; (ok && r == uri) || (!ok && uri == "") {
			continue
		}
		if !cloned {
			own, cloned = maps.Clone(rendered), true
		}
		own[p] = uri
		b.WriteString(" xmlns")
		if p != "" {
			b.WriteByte(':')
			b.WriteString(p)
		}
		b.WriteString(`="`)
		escapeAttr(b, uri)
		b.WriteByte('"')
	}
	attrs := slices.Clone(e.Attrs)
	slices.SortFunc(attrs, func(x, y attr) int {
		if c := strings.Compare(x.Space, y.Space); c != 0 {
			return c
		}
		return strings.Compare(x.Local, y.Local)
	})
	for _, a := range attrs {
		b.WriteByte(' ')
		writeQName(b, a.Prefix, a.Local)
		b.WriteString(`="`)
		escapeAttr(b, a.Value)
		b.WriteByte('"')
	}
	b.WriteByte('>')
	if b.Len() > maxCanonicalSize {
		return false
	}
	for _, c := range e.Children {
		switch c := c.(type) {
		case *element:
			if c != skip && !c14n(b, c, skip, own, inclusive) {
				return false
			}
		case text:
			escapeText(b, string(c))
		}
	}
	b.WriteString("</")
	writeQName(b, e.Prefix, e.Local)
	b.WriteByte('>')
	return b.Len() <= maxCanonicalSize
}

func writeQName(b *bytes.Buffer, prefix, local string) {
	if prefix != "" {
		b.WriteString(prefix)
		b.WriteByte(':')
	}
	b.WriteString(local)
}

func escapeText(b *bytes.Buffer, s string) {
	for _, r := range s {
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '\r':
			b.WriteString("&#xD;")
		default:
			b.WriteRune(r)
		}
	}
}

func escapeAttr(b *bytes.Buffer, s string) {
	for _, r := range s {
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '"':
			b.WriteString("&quot;")
		case '\t':
			b.WriteString("&#x9;")
		case '\n':
			b.WriteString("&#xA;")
		case '\r':
			b.WriteString("&#xD;")
		default:
			b.WriteRune(r)
		}
	}
}
