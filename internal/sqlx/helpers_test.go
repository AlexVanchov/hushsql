package sqlx

import (
	"testing"

	"github.com/AlexVanchov/hushsql/internal/policy"
)

const testPolicyYAML = `
backend: {dsn: "root:x@tcp(127.0.0.1:3306)/"}
users:
  app: {password: p, role: app}
roles:
  app: {plaintext_budget: 10/min}
tables:
  customers:
    subject: id
    sensitive:
      email: {normalize: email, mask: email}
      phone: {normalize: digits, mask: last4}
`

func testPolicy(t *testing.T) *policy.Policy {
	t.Helper()
	p, err := policy.Parse([]byte(testPolicyYAML))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func testSchema(schema, table string) ([]Column, error) {
	return []Column{
		{Name: "id", Type: "bigint", AutoIncrement: true},
		{Name: "name", Type: "varchar(100)"},
		{Name: "email", Type: "varbinary(1065)"},
		{Name: "email__bidx", Type: "binary(16)"},
		{Name: "phone", Type: "varbinary(173)"},
		{Name: "phone__bidx", Type: "binary(16)"},
		{Name: "created_at", Type: "datetime"},
	}, nil
}
