// Package openapi embeds the REST API contract served by the HTTP transport.
package openapi

import _ "embed"

// Document is the OpenAPI 3.0 description of the REST API.
//
//go:embed gophkeeper.yaml
var Document []byte
