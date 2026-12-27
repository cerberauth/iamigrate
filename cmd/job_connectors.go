package cmd

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/cerberauth/iamigrate/internal/jobs"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	"github.com/cerberauth/iamigrate/pkg/connector/auth0"
	"github.com/cerberauth/iamigrate/pkg/connector/azureb2c"
	"github.com/cerberauth/iamigrate/pkg/connector/cognito"
	"github.com/cerberauth/iamigrate/pkg/connector/firebase"
	"github.com/cerberauth/iamigrate/pkg/connector/flatfile"
	"github.com/cerberauth/iamigrate/pkg/connector/keycloak"
	"github.com/cerberauth/iamigrate/pkg/connector/kratos"
	"github.com/cerberauth/iamigrate/pkg/connector/ldapsource"
	"github.com/cerberauth/iamigrate/pkg/connector/sapcdc"
	"github.com/cerberauth/iamigrate/pkg/connector/scim"
	"github.com/cerberauth/iamigrate/pkg/connector/sqlsource"
	"github.com/cerberauth/iamigrate/pkg/mapping"
)

// Job params that configure the connectors, on top of the generic ones in
// package jobs. They are stored with the job, so none of them is a secret:
// credentials are always read from the environment when a step runs (the
// same variables the other commands fall back to).
const (
	paramInput             = "in"
	paramFormat            = "format"
	paramSourceMapping     = "source_mapping"
	paramOrganizations     = "organizations"
	paramRoles             = "roles"
	paramMemberships       = "memberships"
	paramDriver            = "driver"
	paramURL               = "url"
	paramBaseDN            = "base_dn"
	paramBindDN            = "bind_dn"
	paramStartTLS          = "starttls"
	paramInsecure          = "insecure"
	paramCAFile            = "ca_file"
	paramGroupsAs          = "groups_as"
	paramGroupBaseDN       = "group_base_dn"
	paramGroupFilter       = "group_filter"
	paramTokenURL          = "token_url"
	paramAPIKey            = "api_key"
	paramDataCenter        = "data_center"
	paramUserKey           = "user_key"
	paramDSNFile           = "dsn_file"
	paramQuery             = "query"
	paramOrgsQuery         = "organizations_query"
	paramRolesQuery        = "roles_query"
	paramMembersQuery      = "memberships_query"
	paramTablePrefix       = "table_prefix"
	paramTargetDriver      = "target_driver"
	paramTargetDSNFile     = "target_dsn_file"
	paramTargetTablePrefix = "target_table_prefix"
	paramTargetTables      = "target_tables"
	paramAdminURL          = "admin_url"
	paramSchemaID          = "schema_id"
	paramSchemaFile        = "schema_file"
	paramConnection        = "connection"
	paramConnectionConfig  = "connection_config"
	paramExportConnection  = "export_connection_id"
	paramExportFields      = "export_fields"
	paramExportLimit       = "export_limit"
	paramExportOrgs        = "export_organizations"
	paramGroupsAsOrgs      = "export_groups_as_organizations"
	paramClientRoles       = "export_client_roles"
	// paramTrue turns a boolean param on.
	paramTrue           = "true"
	paramHashRounds     = "hash_rounds"
	paramHashMemCost    = "hash_mem_cost"
	paramTenant         = "tenant"
	paramExtensionAttrs = "extension_attributes"
	paramFilter         = "filter"
	paramUserPoolID     = "user_pool_id"
	paramRegion         = "region"
	paramEndpointURL    = "endpoint_url"
)

// jobConnectors builds the connectors of a job from its params.
func jobConnectors() jobs.Connectors {
	return jobs.Connectors{
		Source:            jobSource,
		Target:            jobTarget,
		ResolveConnection: jobResolveConnection,
	}
}

// jobMapping loads the job's mapping.yaml, whose export.record strategy the
// kratos, keycloak, firebase and auth0 sources apply to their raw records;
// the zero mapping when the job has none.
func jobMapping(p map[string]string) (mapping.Mapping, error) {
	path := p[jobs.ParamMapping]
	if path == "" {
		return mapping.Mapping{}, nil
	}
	return mapping.Load(path)
}

func jobSource(j *jobs.Job) (connector.SourceConnector, connector.ExportOptions, error) {
	p := j.Params
	switch name := p[jobs.ParamSource]; name {
	case flatfile.Name:
		if p[paramInput] == "" {
			return nil, nil, fmt.Errorf("param %q is required for source %s", paramInput, name)
		}
		var m mapping.Mapping
		if path := p[paramSourceMapping]; path != "" {
			var err error
			if m, err = mapping.Load(path); err != nil {
				return nil, nil, err
			}
		}
		format := p[paramFormat]
		if format == "" {
			format = "csv"
		}
		return flatfile.New(), flatfile.ExportOptions{
			Path: p[paramInput], Format: flatfile.Format(format), Mapping: m,
			Organizations: flatfileInput(p[paramOrganizations]).file(format),
			Roles:         flatfileInput(p[paramRoles]).file(format),
			Memberships:   flatfileInput(p[paramMemberships]).file(format),
		}, nil
	case keycloak.Name:
		if p[paramInput] == "" {
			return nil, nil, fmt.Errorf("param %q is required for source %s", paramInput, name)
		}
		m, err := jobMapping(p)
		if err != nil {
			return nil, nil, err
		}
		return keycloak.New(nil), keycloak.ExportOptions{
			Path: p[paramInput], Mapping: m, Organizations: p[paramExportOrgs] == paramTrue,
			GroupsAsOrganizations: p[paramGroupsAsOrgs] == paramTrue, ClientRoles: p[paramClientRoles] == paramTrue,
		}, nil
	case scim.Name:
		client, err := (&scimFlags{url: p[paramURL], tokenURL: p[paramTokenURL]}).client()
		if err != nil {
			return nil, nil, err
		}
		switch p[paramGroupsAs] {
		case scim.GroupsAsOrganizations, scim.GroupsAsRoles, scim.GroupsAsNone:
		default:
			return nil, nil, fmt.Errorf("param %q is required for source %s: organizations, roles or none", paramGroupsAs, name)
		}
		return scim.New(client), scim.ExportOptions{GroupsAs: p[paramGroupsAs]}, nil
	case ldapsource.Name, ldapsource.ActiveDirectoryName:
		opts, err := ldapFlags{
			url: p[paramURL], baseDN: p[paramBaseDN], bindDN: p[paramBindDN], caFile: p[paramCAFile],
			startTLS: p[paramStartTLS] == paramTrue, insecure: p[paramInsecure] == paramTrue,
			groupsAs: p[paramGroupsAs], groupBaseDN: p[paramGroupBaseDN], groupFilter: p[paramGroupFilter],
		}.options(p[paramFilter])
		if err != nil {
			return nil, nil, err
		}
		if opts.Mapping, err = jobMapping(p); err != nil {
			return nil, nil, err
		}
		if name == ldapsource.ActiveDirectoryName {
			return ldapsource.NewActiveDirectory(), opts, nil
		}
		return ldapsource.New(), opts, nil
	case sapcdc.Name:
		client, err := (&sapCDCFlags{apiKey: p[paramAPIKey], dataCenter: p[paramDataCenter], userKey: p[paramUserKey]}).client()
		if err != nil {
			return nil, nil, err
		}
		opts := sapcdc.ExportOptions{Query: p[paramQuery]}
		if opts.Limit, err = intParam(p, paramExportLimit, 0); err != nil {
			return nil, nil, err
		}
		return sapcdc.New(client), opts, nil
	case sqlsource.Name:
		// The DSN is never a param: it comes from a file or $SQL_DSN.
		opts, err := sqlFlags{
			driver: p[paramDriver], dsnFile: p[paramDSNFile], query: p[paramQuery],
			organizationsQuery: p[paramOrgsQuery], rolesQuery: p[paramRolesQuery], membershipsQuery: p[paramMembersQuery],
		}.options()
		if err != nil {
			return nil, nil, err
		}
		if path := p[paramSourceMapping]; path != "" {
			if opts.Mapping, err = mapping.Load(path); err != nil {
				return nil, nil, err
			}
		}
		return sqlsource.New(), opts, nil
	case kratos.Name:
		url := flagOrEnv(p[paramAdminURL], "KRATOS_ADMIN_URL")
		if url == "" {
			return nil, nil, fmt.Errorf("param %q (or $KRATOS_ADMIN_URL) is required for source %s", paramAdminURL, name)
		}
		m, err := jobMapping(p)
		if err != nil {
			return nil, nil, err
		}
		return kratos.New(kratos.NewClient(url), ""), kratos.ExportOptions{Mapping: m}, nil
	case firebase.Name:
		client, err := (&firebaseFlags{}).client()
		if err != nil {
			return nil, nil, err
		}
		hash := firebaseHashFlags{rounds: 8, memCost: 14}
		if hash.rounds, err = intParam(p, paramHashRounds, hash.rounds); err != nil {
			return nil, nil, err
		}
		if hash.memCost, err = intParam(p, paramHashMemCost, hash.memCost); err != nil {
			return nil, nil, err
		}
		scrypt, err := hash.config()
		if err != nil {
			return nil, nil, err
		}
		m, err := jobMapping(p)
		if err != nil {
			return nil, nil, err
		}
		return firebase.New(client), firebase.ExportOptions{Scrypt: scrypt, Mapping: m, Organizations: p[paramExportOrgs] == paramTrue}, nil
	case auth0.Name:
		client, err := (&auth0Flags{}).client()
		if err != nil {
			return nil, nil, err
		}
		opts := auth0.ExportOptions{ConnectionID: p[paramExportConnection], Organizations: p[paramExportOrgs] == paramTrue}
		if f := p[paramExportFields]; f != "" {
			opts.Fields = strings.Split(f, ",")
		}
		if err := auth0.ValidateExportFields(opts.Fields); err != nil {
			return nil, nil, err
		}
		if opts.Limit, err = intParam(p, paramExportLimit, 0); err != nil {
			return nil, nil, err
		}
		if opts.Mapping, err = jobMapping(p); err != nil {
			return nil, nil, err
		}
		return auth0.New(client), opts, nil
	case azureb2c.Name:
		client, err := (&azureB2CFlags{tenant: p[paramTenant]}).client()
		if err != nil {
			return nil, nil, err
		}
		opts := azureb2c.ExportOptions{Filter: p[paramFilter]}
		if a := p[paramExtensionAttrs]; a != "" {
			opts.ExtensionAttributes = strings.Split(a, ",")
		}
		if err := azureb2c.ValidateExtensionAttributes(opts.ExtensionAttributes); err != nil {
			return nil, nil, err
		}
		if opts.Limit, err = intParam(p, paramExportLimit, 0); err != nil {
			return nil, nil, err
		}
		if opts.Mapping, err = jobMapping(p); err != nil {
			return nil, nil, err
		}
		return azureb2c.New(client), opts, nil
	default:
		if appsource.Has(name) {
			return jobAppSource(name, p)
		}
		return nil, nil, fmt.Errorf("unsupported source %q (supports %s, \"flatfile\", \"sql\", \"kratos\", \"keycloak\", \"firebase\", \"auth0\", \"azure-ad-b2c\", \"ldap\", \"activedirectory\", \"scim\", and \"sap-cdc\")", name, quotedNames(appsource.Names()))
	}
}

func jobAppSource(name string, p map[string]string) (connector.SourceConnector, connector.ExportOptions, error) {
	flags := sqlFlags{driver: p[paramDriver], dsnFile: p[paramDSNFile], query: p[paramQuery]}
	flags.tablePrefix, flags.tablePrefixSet = p[paramTablePrefix]
	opts, err := flags.appOptions(name)
	if err != nil {
		return nil, nil, err
	}
	if path := p[paramSourceMapping]; path != "" {
		if opts.Mapping, err = mapping.Load(path); err != nil {
			return nil, nil, err
		}
	}
	src, err := appsource.New(name)
	if err != nil {
		return nil, nil, err
	}
	return src, opts, nil
}

func jobTarget(j *jobs.Job) (connector.TargetConnector, error) {
	p := j.Params
	switch name := p[jobs.ParamTarget]; name {
	case auth0.Name:
		client, err := (&auth0Flags{}).client()
		if err != nil {
			return nil, err
		}
		c := auth0.New(client)
		if path := p[paramConnectionConfig]; path != "" {
			if c.ConnectionConfig, err = auth0.LoadConnectionConfig(path); err != nil {
				return nil, err
			}
		}
		return c, nil
	case kratos.Name:
		url := flagOrEnv(p[paramAdminURL], "KRATOS_ADMIN_URL")
		if url == "" {
			return nil, fmt.Errorf("param %q (or $KRATOS_ADMIN_URL) is required for target %s", paramAdminURL, name)
		}
		schemaID := p[paramSchemaID]
		if schemaID == "" {
			schemaID = "default"
		}
		c := kratos.New(kratos.NewClient(url), schemaID)
		if path := p[paramSchemaFile]; path != "" {
			var err error
			if c.IdentitySchema, err = kratos.LoadIdentitySchema(path); err != nil {
				return nil, err
			}
		}
		return c, nil
	case keycloak.Name:
		client, err := (&keycloakFlags{}).client()
		if err != nil {
			return nil, err
		}
		return keycloak.New(client), nil
	case firebase.Name:
		client, err := (&firebaseFlags{}).client()
		if err != nil {
			return nil, err
		}
		return firebase.New(client), nil
	case cognito.Name:
		client, err := (&cognitoFlags{userPoolID: p[paramUserPoolID], region: p[paramRegion], endpointURL: p[paramEndpointURL]}).client()
		if err != nil {
			return nil, err
		}
		return cognito.New(client), nil
	case scim.Name:
		client, err := (&scimFlags{url: p[paramURL], tokenURL: p[paramTokenURL]}).client()
		if err != nil {
			return nil, err
		}
		return scim.New(client), nil
	case sapcdc.Name:
		client, err := (&sapCDCFlags{apiKey: p[paramAPIKey], dataCenter: p[paramDataCenter], userKey: p[paramUserKey]}).client()
		if err != nil {
			return nil, err
		}
		return sapcdc.New(client), nil
	case "":
		return nil, fmt.Errorf("param %q is required", jobs.ParamTarget)
	default:
		if appsource.HasTarget(name) {
			tables, err := parseTables(p[paramTargetTables])
			if err != nil {
				return nil, err
			}
			return appTargetFlags{
				driver: p[paramTargetDriver], dsnFile: p[paramTargetDSNFile], tablePrefix: p[paramTargetTablePrefix], tables: tables,
			}.target(name)
		}
		return nil, fmt.Errorf("unsupported target %q (supports %s, \"auth0\", \"kratos\", \"keycloak\", \"firebase\", \"cognito\", \"scim\", and \"sap-cdc\")", name, quotedNames(appsource.TargetNames()))
	}
}

// jobResolveConnection looks up an Auth0 database connection by name, or
// the tenant's only one, when the job doesn't name its ID, as import auth0
// does. Other targets have no connection.
func jobResolveConnection(ctx context.Context, j *jobs.Job, current string) (string, error) {
	if j.Params[jobs.ParamTarget] != auth0.Name {
		return current, nil
	}
	name := j.Params[paramConnection]
	if name == "" && current != "" {
		return current, nil
	}
	client, err := (&auth0Flags{}).client()
	if err != nil {
		return "", err
	}
	id, err := auth0.ResolveConnectionID(ctx, client, name)
	if err != nil {
		return "", fmt.Errorf("%w; set connection_id (or connection_id in mapping.yaml), or connection to pick one by name", err)
	}
	return id, nil
}

func intParam(p map[string]string, key string, def int) (int, error) {
	v := p[key]
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("param %q: %w", key, err)
	}
	return n, nil
}
