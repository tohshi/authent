package authhttp

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tohshi/authent"
)

// The SCIM schema URIs of RFC 7643 and RFC 7644.
const (
	scimUserSchema     = "urn:ietf:params:scim:schemas:core:2.0:User"
	scimGroupSchema    = "urn:ietf:params:scim:schemas:core:2.0:Group"
	scimListSchema     = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	scimPatchSchema    = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	scimErrorSchema    = "urn:ietf:params:scim:api:messages:2.0:Error"
	scimConfigSchema   = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
	scimResourceSchema = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"
	scimSchemaSchema   = "urn:ietf:params:scim:schemas:core:2.0:Schema"
	scimContentType    = "application/scim+json"
	scimMaxBody        = 1 << 20
	scimMaxResults     = 1000
)

// SCIM returns a SCIM 2.0 service provider (RFC 7643, RFC 7644) through
// which the directories of organizations provision users and groups.
// Mount it under a prefix with http.StripPrefix, such as
//
//	mux.Handle("/scim/v2/", http.StripPrefix("/scim/v2", h.SCIM()))
//
// and give each directory the URL of the prefix and the bearer token of
// its connection (Organizations.CreateSCIMConnection). It resolves the
// tenant as the Handler does, and asks the Limiter about every request,
// with an Endpoint that starts with "SCIM ".
//
// It serves /Users and /Groups with GET (filters "attribute eq value" on
// userName, externalId and displayName, with startIndex and count), POST,
// PUT, PATCH and DELETE, and /ServiceProviderConfig, /ResourceTypes and
// /Schemas. Attributes other than those of authent.DirectoryUser and
// DirectoryGroup are accepted and ignored.
func (h *Handler) SCIM() http.Handler {
	mux := http.NewServeMux()
	routes := map[string]func(*scimRequest){
		"GET /ServiceProviderConfig": scimConfig,
		"GET /ResourceTypes":         scimResourceTypes,
		"GET /ResourceTypes/{id}":    scimResourceTypes,
		"GET /Schemas":               scimSchemas,
		"GET /Schemas/{id}":          scimSchemas,
		"GET /Users":                 scimListUsers,
		"POST /Users":                scimCreateUser,
		"GET /Users/{id}":            scimGetUser,
		"PUT /Users/{id}":            scimReplaceUser,
		"PATCH /Users/{id}":          scimPatchUser,
		"DELETE /Users/{id}":         scimDeleteUser,
		"GET /Groups":                scimListGroups,
		"POST /Groups":               scimCreateGroup,
		"GET /Groups/{id}":           scimGetGroup,
		"PUT /Groups/{id}":           scimReplaceGroup,
		"PATCH /Groups/{id}":         scimPatchGroup,
		"DELETE /Groups/{id}":        scimDeleteGroup,
		"GET /Users/.search":         nil,
		"POST /Users/.search":        nil,
		"POST /Groups/.search":       nil,
		"POST /Bulk":                 nil,
		"GET /Me":                    nil,
	}
	for pattern, fn := range routes {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			h.serveSCIM(w, r, pattern, fn)
		})
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		scimError(w, http.StatusNotFound, "", "unknown endpoint")
	})
	return mux
}

type scimRequest struct {
	w    http.ResponseWriter
	r    *http.Request
	d    *authent.Directory
	base string
}

func (h *Handler) serveSCIM(w http.ResponseWriter, r *http.Request, pattern string, fn func(*scimRequest)) {
	if fn == nil {
		scimError(w, http.StatusNotImplemented, "", "not supported")
		return
	}
	if err := h.allow(r.Context(), Attempt{Request: r, Endpoint: "SCIM " + pattern}); err != nil {
		scimFail(w, err)
		return
	}
	r, err := h.resolveTenant(r)
	if err != nil {
		scimFail(w, err)
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || token == "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="SCIM"`)
		scimError(w, http.StatusUnauthorized, "", "missing bearer token")
		return
	}
	d, err := h.tenant(r).Directory(r.Context(), token)
	if err != nil {
		if errors.Is(err, authent.ErrUnauthenticated) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="SCIM", error="invalid_token"`)
		}
		scimFail(w, err)
		return
	}
	// The prefix that the application mounted the handler under is what
	// StripPrefix took off the request's path.
	path := r.URL.EscapedPath()
	if u, err := url.ParseRequestURI(r.RequestURI); err == nil {
		path = u.EscapedPath()
	}
	base := "https://" + r.Host + strings.TrimSuffix(path, r.URL.EscapedPath())
	w.Header().Set("Cache-Control", "no-store")
	fn(&scimRequest{w: w, r: r, d: d, base: base})
}

func scimJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", scimContentType)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func scimError(w http.ResponseWriter, status int, scimType, detail string) {
	body := map[string]any{"schemas": []string{scimErrorSchema}, "status": strconv.Itoa(status)}
	if scimType != "" {
		body["scimType"] = scimType
	}
	if detail != "" {
		body["detail"] = detail
	}
	scimJSON(w, status, body)
}

// scimFail answers with the SCIM error for err.
func scimFail(w http.ResponseWriter, err error) {
	code := authent.CodeOf(err)
	switch code {
	case authent.CodeUserNotFound, authent.CodeGroupNotFound, authent.CodeTenantNotFound:
		scimError(w, http.StatusNotFound, "", string(code))
	case authent.CodeSCIMUserExists, authent.CodeAccountExists:
		scimError(w, http.StatusConflict, "uniqueness", string(code))
	case authent.CodeSCIMChanged:
		scimError(w, http.StatusPreconditionFailed, "", string(code))
	case authent.CodeInvalidSCIMToken:
		scimError(w, http.StatusUnauthorized, "", string(code))
	case authent.CodeRateLimited:
		scimError(w, http.StatusTooManyRequests, "", string(code))
	case "":
		scimError(w, http.StatusInternalServerError, "", "internal error")
	default:
		switch {
		case errors.Is(err, authent.ErrInvalidInput):
			scimError(w, http.StatusBadRequest, "invalidValue", string(code))
		case errors.Is(err, authent.ErrForbidden):
			scimError(w, http.StatusForbidden, "", string(code))
		default:
			scimError(w, http.StatusBadRequest, "", string(code))
		}
	}
}

func (s *scimRequest) decode(v any) bool {
	body, err := io.ReadAll(io.LimitReader(s.r.Body, scimMaxBody+1))
	if err != nil || len(body) > scimMaxBody {
		scimError(s.w, http.StatusRequestEntityTooLarge, "", "body too large")
		return false
	}
	// Attribute names are case-insensitive (RFC 7643 §2.1), as
	// encoding/json matches them.
	if err := json.Unmarshal(body, v); err != nil {
		scimError(s.w, http.StatusBadRequest, "invalidSyntax", "invalid JSON")
		return false
	}
	return true
}

// page reads startIndex and count.
func (s *scimRequest) page() (offset, limit int, ok bool) {
	q := s.r.URL.Query()
	start, limit := 1, 100
	var err error
	if v := q.Get("startIndex"); v != "" {
		if start, err = strconv.Atoi(v); err != nil {
			scimError(s.w, http.StatusBadRequest, "invalidValue", "invalid startIndex")
			return 0, 0, false
		}
		start = max(start, 1)
	}
	if v := q.Get("count"); v != "" {
		if limit, err = strconv.Atoi(v); err != nil {
			scimError(s.w, http.StatusBadRequest, "invalidValue", "invalid count")
			return 0, 0, false
		}
		limit = min(max(limit, 0), scimMaxResults)
	}
	return start - 1, limit, true
}

// filter parses a filter of the form `attribute eq "value"` on one of
// attrs.
func (s *scimRequest) filter(attrs ...string) (attr, value string, ok bool) {
	f := strings.TrimSpace(s.r.URL.Query().Get("filter"))
	if f == "" {
		return "", "", true
	}
	name, rest, found := strings.Cut(f, " ")
	op, raw, found2 := strings.Cut(strings.TrimSpace(rest), " ")
	if !found || !found2 || !strings.EqualFold(op, "eq") {
		scimError(s.w, http.StatusBadRequest, "invalidFilter", "only `attribute eq value` filters are supported")
		return "", "", false
	}
	for _, a := range attrs {
		if strings.EqualFold(name, a) {
			attr = a
		}
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &value); attr == "" || err != nil {
		scimError(s.w, http.StatusBadRequest, "invalidFilter", "unsupported filter")
		return "", "", false
	}
	return attr, value, true
}

func (s *scimRequest) list(total int, offset int, resources []any) {
	scimJSON(s.w, http.StatusOK, map[string]any{
		"schemas": []string{scimListSchema}, "totalResults": total,
		"startIndex": offset + 1, "itemsPerPage": len(resources), "Resources": resources,
	})
}

type scimMeta struct {
	ResourceType string `json:"resourceType"`
	Created      string `json:"created"`
	LastModified string `json:"lastModified"`
	Location     string `json:"location"`
	Version      string `json:"version"`
}

func meta(typ, location string, created, modified time.Time, version int64) scimMeta {
	return scimMeta{
		ResourceType: typ, Location: location, Version: `W/"` + strconv.FormatInt(version, 10) + `"`,
		Created: created.UTC().Format(time.RFC3339), LastModified: modified.UTC().Format(time.RFC3339),
	}
}

type scimEmail struct {
	Value   string `json:"value"`
	Type    string `json:"type,omitempty"`
	Primary bool   `json:"primary,omitempty"`
}

type scimName struct {
	GivenName  string `json:"givenName,omitempty"`
	FamilyName string `json:"familyName,omitempty"`
	Formatted  string `json:"formatted,omitempty"`
}

type scimUser struct {
	Schemas     []string    `json:"schemas"`
	ID          string      `json:"id,omitempty"`
	ExternalID  string      `json:"externalId,omitempty"`
	UserName    string      `json:"userName"`
	Name        *scimName   `json:"name,omitempty"`
	DisplayName string      `json:"displayName,omitempty"`
	Active      *scimBool   `json:"active,omitempty"`
	Emails      []scimEmail `json:"emails,omitempty"`
	Meta        *scimMeta   `json:"meta,omitempty"`
}

// scimBool is a boolean that also accepts the strings "true" and
// "false", which some directories send.
type scimBool bool

func (b *scimBool) UnmarshalJSON(data []byte) error {
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	switch v := v.(type) {
	case bool:
		*b = scimBool(v)
	case string:
		parsed, err := strconv.ParseBool(strings.ToLower(v))
		if err != nil {
			return err
		}
		*b = scimBool(parsed)
	default:
		return fmt.Errorf("invalid boolean %s", data)
	}
	return nil
}

func (s *scimRequest) userBody(u *authent.DirectoryUser) scimUser {
	active := scimBool(u.Active)
	out := scimUser{
		Schemas: []string{scimUserSchema}, ID: u.ID, ExternalID: u.ExternalID, UserName: u.UserName,
		DisplayName: u.DisplayName, Active: &active,
		Emails: []scimEmail{{Value: u.Email, Type: "work", Primary: true}},
	}
	if u.GivenName != "" || u.FamilyName != "" {
		out.Name = &scimName{GivenName: u.GivenName, FamilyName: u.FamilyName}
	}
	m := meta("User", s.base+"/Users/"+u.ID, u.CreatedAt, u.UpdatedAt, u.Version)
	out.Meta = &m
	return out
}

// directoryUser returns in as a DirectoryUser, with Active true unless
// in says otherwise.
func directoryUser(in scimUser) authent.DirectoryUser {
	u := authent.DirectoryUser{ExternalID: in.ExternalID, UserName: in.UserName, DisplayName: in.DisplayName, Active: true}
	if in.Active != nil {
		u.Active = bool(*in.Active)
	}
	if in.Name != nil {
		u.GivenName, u.FamilyName = in.Name.GivenName, in.Name.FamilyName
	}
	u.Email = primaryEmail(in.Emails)
	return u
}

func primaryEmail(emails []scimEmail) string {
	for _, e := range emails {
		if e.Primary {
			return e.Value
		}
	}
	if len(emails) > 0 {
		return emails[0].Value
	}
	return ""
}

func scimListUsers(s *scimRequest) {
	attr, value, ok := s.filter("userName", "externalId")
	if !ok {
		return
	}
	offset, limit, ok := s.page()
	if !ok {
		return
	}
	q := authent.DirectoryQuery{Offset: offset, Limit: max(limit, 1)}
	switch attr {
	case "userName":
		q.Name = value
	case "externalId":
		q.ExternalID = value
	}
	users, total, err := s.d.Users(s.r.Context(), q)
	if err != nil {
		scimFail(s.w, err)
		return
	}
	resources := []any{}
	for i := range users {
		if len(resources) < limit {
			resources = append(resources, s.userBody(&users[i]))
		}
	}
	s.list(total, offset, resources)
}

func scimGetUser(s *scimRequest) {
	u, err := s.d.User(s.r.Context(), s.r.PathValue("id"))
	if err != nil {
		scimFail(s.w, err)
		return
	}
	scimJSON(s.w, http.StatusOK, s.userBody(u))
}

func scimCreateUser(s *scimRequest) {
	var in scimUser
	if !s.decode(&in) {
		return
	}
	u, err := s.d.CreateUser(s.r.Context(), directoryUser(in))
	if err != nil {
		scimFail(s.w, err)
		return
	}
	s.w.Header().Set("Location", s.base+"/Users/"+u.ID)
	scimJSON(s.w, http.StatusCreated, s.userBody(u))
}

func scimReplaceUser(s *scimRequest) {
	var in scimUser
	if !s.decode(&in) {
		return
	}
	u := directoryUser(in)
	u.ID = s.r.PathValue("id")
	out, err := s.d.UpdateUser(s.r.Context(), u)
	if err != nil {
		scimFail(s.w, err)
		return
	}
	scimJSON(s.w, http.StatusOK, s.userBody(out))
}

func scimDeleteUser(s *scimRequest) {
	if err := s.d.DeleteUser(s.r.Context(), s.r.PathValue("id")); err != nil {
		scimFail(s.w, err)
		return
	}
	s.w.WriteHeader(http.StatusNoContent)
}

type scimPatch struct {
	Schemas    []string `json:"schemas"`
	Operations []struct {
		Op    string          `json:"op"`
		Path  string          `json:"path"`
		Value json.RawMessage `json:"value"`
	} `json:"Operations"`
}

// applyUser applies one operation to u. Unknown attributes are ignored.
func applyUser(u *authent.DirectoryUser, op, path string, value json.RawMessage) error {
	op = strings.ToLower(op)
	if op != "add" && op != "replace" && op != "remove" {
		return fmt.Errorf("unknown op %q", op)
	}
	if path == "" {
		if op == "remove" {
			return errors.New("remove without a path")
		}
		var attrs map[string]json.RawMessage
		if err := json.Unmarshal(value, &attrs); err != nil {
			return err
		}
		for name, v := range attrs {
			if err := applyUser(u, op, name, v); err != nil {
				return err
			}
		}
		return nil
	}
	str := func(dst *string) error {
		if op == "remove" {
			*dst = ""
			return nil
		}
		return json.Unmarshal(value, dst)
	}
	lower := strings.ToLower(path)
	switch {
	case lower == "active":
		if op == "remove" {
			u.Active = false
			return nil
		}
		var b scimBool
		if err := json.Unmarshal(value, &b); err != nil {
			return err
		}
		u.Active = bool(b)
	case lower == "username":
		return str(&u.UserName)
	case lower == "externalid":
		return str(&u.ExternalID)
	case lower == "displayname":
		return str(&u.DisplayName)
	case lower == "name.givenname":
		return str(&u.GivenName)
	case lower == "name.familyname":
		return str(&u.FamilyName)
	case lower == "name":
		var n scimName
		if op != "remove" {
			if err := json.Unmarshal(value, &n); err != nil {
				return err
			}
		}
		u.GivenName, u.FamilyName = n.GivenName, n.FamilyName
	case lower == "emails":
		if op == "remove" {
			return nil
		}
		var emails []scimEmail
		if err := json.Unmarshal(value, &emails); err != nil {
			return err
		}
		if e := primaryEmail(emails); e != "" {
			u.Email = e
		}
	case strings.HasPrefix(lower, "emails[") && strings.HasSuffix(lower, "].value"):
		if op == "remove" {
			return nil
		}
		return json.Unmarshal(value, &u.Email)
	}
	return nil
}

func scimPatchUser(s *scimRequest) {
	var in scimPatch
	if !s.decode(&in) {
		return
	}
	ctx := s.r.Context()
	for attempt := 0; ; attempt++ {
		u, err := s.d.User(ctx, s.r.PathValue("id"))
		if err != nil {
			scimFail(s.w, err)
			return
		}
		for _, op := range in.Operations {
			if err := applyUser(u, op.Op, op.Path, op.Value); err != nil {
				scimError(s.w, http.StatusBadRequest, "invalidValue", err.Error())
				return
			}
		}
		out, err := s.d.UpdateUser(ctx, *u)
		if authent.CodeOf(err) == authent.CodeSCIMChanged && attempt < 5 {
			continue
		}
		if err != nil {
			scimFail(s.w, err)
			return
		}
		scimJSON(s.w, http.StatusOK, s.userBody(out))
		return
	}
}

type scimMember struct {
	Value   string `json:"value"`
	Display string `json:"display,omitempty"`
	Ref     string `json:"$ref,omitempty"`
}

type scimGroup struct {
	Schemas     []string     `json:"schemas"`
	ID          string       `json:"id,omitempty"`
	ExternalID  string       `json:"externalId,omitempty"`
	DisplayName string       `json:"displayName"`
	Members     []scimMember `json:"members"`
	Meta        *scimMeta    `json:"meta,omitempty"`
}

func (s *scimRequest) groupBody(g *authent.DirectoryGroup, members bool) scimGroup {
	out := scimGroup{Schemas: []string{scimGroupSchema}, ID: g.ID, ExternalID: g.ExternalID, DisplayName: g.DisplayName, Members: []scimMember{}}
	if members {
		for _, m := range g.Members {
			out.Members = append(out.Members, scimMember{Value: m, Ref: s.base + "/Users/" + m})
		}
	}
	m := meta("Group", s.base+"/Groups/"+g.ID, g.CreatedAt, g.UpdatedAt, g.Version)
	out.Meta = &m
	return out
}

func memberIDs(ms []scimMember) []string {
	out := make([]string, 0, len(ms))
	for _, m := range ms {
		out = append(out, m.Value)
	}
	return out
}

// excludesMembers reports whether the request asks to leave members out,
// as directories do to keep large groups cheap.
func (s *scimRequest) excludesMembers() bool {
	for a := range strings.SplitSeq(s.r.URL.Query().Get("excludedAttributes"), ",") {
		if strings.EqualFold(strings.TrimSpace(a), "members") {
			return true
		}
	}
	return false
}

func scimListGroups(s *scimRequest) {
	attr, value, ok := s.filter("displayName", "externalId")
	if !ok {
		return
	}
	offset, limit, ok := s.page()
	if !ok {
		return
	}
	q := authent.DirectoryQuery{Offset: offset, Limit: max(limit, 1)}
	switch attr {
	case "displayName":
		q.Name = value
	case "externalId":
		q.ExternalID = value
	}
	groups, total, err := s.d.Groups(s.r.Context(), q)
	if err != nil {
		scimFail(s.w, err)
		return
	}
	resources := []any{}
	for i := range groups {
		if len(resources) < limit {
			resources = append(resources, s.groupBody(&groups[i], !s.excludesMembers()))
		}
	}
	s.list(total, offset, resources)
}

func scimGetGroup(s *scimRequest) {
	g, err := s.d.Group(s.r.Context(), s.r.PathValue("id"))
	if err != nil {
		scimFail(s.w, err)
		return
	}
	scimJSON(s.w, http.StatusOK, s.groupBody(g, !s.excludesMembers()))
}

func scimCreateGroup(s *scimRequest) {
	var in scimGroup
	if !s.decode(&in) {
		return
	}
	g, err := s.d.CreateGroup(s.r.Context(), authent.DirectoryGroup{ExternalID: in.ExternalID, DisplayName: in.DisplayName, Members: memberIDs(in.Members)})
	if err != nil {
		scimFail(s.w, err)
		return
	}
	s.w.Header().Set("Location", s.base+"/Groups/"+g.ID)
	scimJSON(s.w, http.StatusCreated, s.groupBody(g, true))
}

func scimReplaceGroup(s *scimRequest) {
	var in scimGroup
	if !s.decode(&in) {
		return
	}
	g, err := s.d.UpdateGroup(s.r.Context(), authent.DirectoryGroup{
		ID: s.r.PathValue("id"), ExternalID: in.ExternalID, DisplayName: in.DisplayName, Members: memberIDs(in.Members),
	})
	if err != nil {
		scimFail(s.w, err)
		return
	}
	scimJSON(s.w, http.StatusOK, s.groupBody(g, true))
}

func scimDeleteGroup(s *scimRequest) {
	if err := s.d.DeleteGroup(s.r.Context(), s.r.PathValue("id")); err != nil {
		scimFail(s.w, err)
		return
	}
	s.w.WriteHeader(http.StatusNoContent)
}

// memberFilter returns the user ID of a path such as
// `members[value eq "id"]`.
func memberFilter(path string) (string, bool) {
	rest, ok := strings.CutPrefix(path, "members[")
	if !ok {
		return "", false
	}
	rest, ok = strings.CutSuffix(rest, "]")
	if !ok {
		return "", false
	}
	name, rest, _ := strings.Cut(strings.TrimSpace(rest), " ")
	op, raw, _ := strings.Cut(strings.TrimSpace(rest), " ")
	var id string
	if !strings.EqualFold(name, "value") || !strings.EqualFold(op, "eq") || json.Unmarshal([]byte(strings.TrimSpace(raw)), &id) != nil {
		return "", false
	}
	return id, true
}

func scimPatchGroup(s *scimRequest) {
	var in scimPatch
	if !s.decode(&in) {
		return
	}
	ctx := s.r.Context()
	id := s.r.PathValue("id")
	var add, remove []string
	var replace *authent.DirectoryGroup
	current := func() (*authent.DirectoryGroup, error) {
		if replace == nil {
			g, err := s.d.Group(ctx, id)
			if err != nil {
				return nil, err
			}
			replace = g
		}
		return replace, nil
	}
	bad := func(detail string) { scimError(s.w, http.StatusBadRequest, "invalidValue", detail) }
	for _, op := range in.Operations {
		kind, path := strings.ToLower(op.Op), strings.TrimSpace(op.Path)
		var members []scimMember
		switch {
		case strings.EqualFold(path, "members"):
			if len(op.Value) > 0 && json.Unmarshal(op.Value, &members) != nil {
				bad("invalid members")
				return
			}
			switch kind {
			case "add":
				add = append(add, memberIDs(members)...)
			case "remove":
				if len(op.Value) == 0 {
					g, err := current()
					if err != nil {
						scimFail(s.w, err)
						return
					}
					g.Members = nil
				}
				remove = append(remove, memberIDs(members)...)
			case "replace":
				g, err := current()
				if err != nil {
					scimFail(s.w, err)
					return
				}
				g.Members = memberIDs(members)
			default:
				bad("unknown op")
				return
			}
		case kind == "remove" && strings.HasPrefix(strings.ToLower(path), "members["):
			m, ok := memberFilter(path)
			if !ok {
				scimError(s.w, http.StatusBadRequest, "invalidPath", "unsupported member path")
				return
			}
			remove = append(remove, m)
		case (kind == "replace" || kind == "add") && (path == "" || strings.EqualFold(path, "displayName") || strings.EqualFold(path, "externalId")):
			g, err := current()
			if err != nil {
				scimFail(s.w, err)
				return
			}
			var attrs map[string]json.RawMessage
			if path != "" {
				attrs = map[string]json.RawMessage{path: op.Value}
			} else if json.Unmarshal(op.Value, &attrs) != nil {
				bad("invalid value")
				return
			}
			for name, v := range attrs {
				var str string
				switch strings.ToLower(name) {
				case "displayname":
					if json.Unmarshal(v, &str) != nil {
						bad("invalid displayName")
						return
					}
					g.DisplayName = str
				case "externalid":
					if json.Unmarshal(v, &str) != nil {
						bad("invalid externalId")
						return
					}
					g.ExternalID = str
				case "members":
					if json.Unmarshal(v, &members) != nil {
						bad("invalid members")
						return
					}
					g.Members = memberIDs(members)
				}
			}
		default:
			// Attributes that authent does not keep are ignored.
		}
	}
	var g *authent.DirectoryGroup
	var err error
	if replace != nil {
		members := append(replace.Members, add...)
		replace.Members = members[:0]
		for _, m := range members {
			if !slices.Contains(remove, m) {
				replace.Members = append(replace.Members, m)
			}
		}
		g, err = s.d.UpdateGroup(ctx, *replace)
	} else {
		g, err = s.d.UpdateGroupMembers(ctx, id, add, remove)
	}
	if err != nil {
		scimFail(s.w, err)
		return
	}
	scimJSON(s.w, http.StatusOK, s.groupBody(g, !s.excludesMembers()))
}

func scimConfig(s *scimRequest) {
	scimJSON(s.w, http.StatusOK, map[string]any{
		"schemas":        []string{scimConfigSchema},
		"patch":          map[string]any{"supported": true},
		"bulk":           map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":         map[string]any{"supported": true, "maxResults": scimMaxResults},
		"changePassword": map[string]any{"supported": false},
		"sort":           map[string]any{"supported": false},
		"etag":           map[string]any{"supported": false},
		"authenticationSchemes": []map[string]any{{
			"type": "oauthbearertoken", "name": "Bearer token", "primary": true,
			"description": "The bearer token of the organization's SCIM connection.",
		}},
		"meta": map[string]any{"resourceType": "ServiceProviderConfig", "location": s.base + "/ServiceProviderConfig"},
	})
}

func scimResourceTypes(s *scimRequest) {
	types := map[string]map[string]any{
		"User":  {"schemas": []string{scimResourceSchema}, "id": "User", "name": "User", "endpoint": "/Users", "schema": scimUserSchema, "meta": map[string]any{"resourceType": "ResourceType", "location": s.base + "/ResourceTypes/User"}},
		"Group": {"schemas": []string{scimResourceSchema}, "id": "Group", "name": "Group", "endpoint": "/Groups", "schema": scimGroupSchema, "meta": map[string]any{"resourceType": "ResourceType", "location": s.base + "/ResourceTypes/Group"}},
	}
	if id := s.r.PathValue("id"); id != "" {
		t, ok := types[id]
		if !ok {
			scimError(s.w, http.StatusNotFound, "", "unknown resource type")
			return
		}
		scimJSON(s.w, http.StatusOK, t)
		return
	}
	s.list(2, 0, []any{types["User"], types["Group"]})
}

func scimAttr(name, typ string, required bool, sub ...map[string]any) map[string]any {
	a := map[string]any{"name": name, "type": typ, "multiValued": false, "required": required, "caseExact": false,
		"mutability": "readWrite", "returned": "default", "uniqueness": "none"}
	if len(sub) > 0 {
		a["subAttributes"] = sub
	}
	return a
}

func scimSchemas(s *scimRequest) {
	emails := scimAttr("emails", "complex", false, scimAttr("value", "string", false), scimAttr("type", "string", false), scimAttr("primary", "boolean", false))
	emails["multiValued"] = true
	members := scimAttr("members", "complex", false, scimAttr("value", "string", false), scimAttr("$ref", "reference", false))
	members["multiValued"] = true
	userName := scimAttr("userName", "string", true)
	userName["uniqueness"] = "server"
	schemas := map[string]map[string]any{
		scimUserSchema: {"schemas": []string{scimSchemaSchema}, "id": scimUserSchema, "name": "User", "attributes": []map[string]any{
			userName, scimAttr("externalId", "string", false), scimAttr("displayName", "string", false), scimAttr("active", "boolean", false),
			scimAttr("name", "complex", false, scimAttr("givenName", "string", false), scimAttr("familyName", "string", false)), emails,
		}},
		scimGroupSchema: {"schemas": []string{scimSchemaSchema}, "id": scimGroupSchema, "name": "Group", "attributes": []map[string]any{
			scimAttr("displayName", "string", true), scimAttr("externalId", "string", false), members,
		}},
	}
	if id := s.r.PathValue("id"); id != "" {
		sc, ok := schemas[id]
		if !ok {
			scimError(s.w, http.StatusNotFound, "", "unknown schema")
			return
		}
		scimJSON(s.w, http.StatusOK, sc)
		return
	}
	s.list(2, 0, []any{schemas[scimUserSchema], schemas[scimGroupSchema]})
}
