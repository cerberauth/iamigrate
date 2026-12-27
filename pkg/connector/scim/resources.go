package scim

// The schema URNs of RFC 7643 and 7644.
const (
	schemaUser       = "urn:ietf:params:scim:schemas:core:2.0:User"
	schemaGroup      = "urn:ietf:params:scim:schemas:core:2.0:Group"
	schemaEnterprise = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
	schemaPatch      = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
)

type name struct {
	GivenName  string `json:"givenName,omitempty"`
	FamilyName string `json:"familyName,omitempty"`
	Formatted  string `json:"formatted,omitempty"`
}

// value is an entry of a multi-valued attribute.
type value struct {
	Value   string `json:"value"`
	Type    string `json:"type,omitempty"`
	Primary bool   `json:"primary,omitempty"`
}

// user is the core and enterprise attributes iamigrate maps.
type user struct {
	Schemas           []string       `json:"schemas,omitempty"`
	ID                string         `json:"id,omitempty"`
	ExternalID        string         `json:"externalId,omitempty"`
	UserName          string         `json:"userName"`
	Name              *name          `json:"name,omitempty"`
	DisplayName       string         `json:"displayName,omitempty"`
	NickName          string         `json:"nickName,omitempty"`
	ProfileURL        string         `json:"profileUrl,omitempty"`
	Locale            string         `json:"locale,omitempty"`
	PreferredLanguage string         `json:"preferredLanguage,omitempty"`
	Emails            []value        `json:"emails,omitempty"`
	PhoneNumbers      []value        `json:"phoneNumbers,omitempty"`
	Photos            []value        `json:"photos,omitempty"`
	Active            *bool          `json:"active,omitempty"`
	Enterprise        map[string]any `json:"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User,omitempty"`
}

type member struct {
	Value string `json:"value"`
	Type  string `json:"type,omitempty"`
}

type group struct {
	Schemas     []string `json:"schemas,omitempty"`
	ID          string   `json:"id,omitempty"`
	ExternalID  string   `json:"externalId,omitempty"`
	DisplayName string   `json:"displayName"`
	Members     []member `json:"members,omitempty"`
}

type patch struct {
	Schemas    []string         `json:"schemas"`
	Operations []patchOperation `json:"Operations"`
}

type patchOperation struct {
	Op    string   `json:"op"`
	Path  string   `json:"path"`
	Value []member `json:"value"`
}
