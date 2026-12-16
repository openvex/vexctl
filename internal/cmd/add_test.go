/*
Copyright 2023 The OpenVEX Authors
SPDX-License-Identifier: Apache-2.0
*/

package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/openvex/go-vex/pkg/vex"
)

const sampleDoc = `{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://openvex.dev/docs/test/vex-test",
  "author": "Test Author",
  "timestamp": "2023-08-16T19:55:22.076684217-06:00",
  "version": 1,
  "statements": [
    {
      "vulnerability": {"name": "CVE-2023-12345"},
      "products": [{"@id": "pkg:apk/wolfi/git@2.39.0"}],
      "status": "fixed"
    }
  ]
}`

// TestAddNoProductFlag tests that add does not error when no product is
// specified via flags (regression test for openvex/vexctl#321).
func TestAddNoProductFlag(t *testing.T) {
	dir := t.TempDir()

	docPath := filepath.Join(dir, "test.openvex.json")
	require.NoError(t, os.WriteFile(docPath, []byte(sampleDoc), 0o600))

	outPath := filepath.Join(dir, "out.openvex.json")

	rootCmd.SetArgs([]string{
		"add",
		"--file", outPath,
		docPath,
		"pkg:apk/wolfi/git@2.41.0",
		"CVE-2023-99999",
		"fixed",
	})

	err := rootCmd.Execute()
	require.NoError(t, err, "add should not fail when product is provided only as a positional argument")
}

// undatedDoc has a statement with no timestamp of its own (#0, not_affected),
// which inherits the document's timestamp, and a later statement about the
// same product and vulnerability (#1, affected). %s takes the document's
// last_updated field, if any.
const undatedDoc = `{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://openvex.dev/docs/test/vex-undated",
  "author": "Test Author",
  "timestamp": "2023-01-01T00:00:00Z",
  %s
  "version": 3,
  "statements": [
    {
      "vulnerability": {"name": "CVE-2023-1111"},
      "products": [{"@id": "pkg:generic/demo@1.0.0"}],
      "status": "not_affected",
      "justification": "vulnerable_code_not_present"
    },
    {
      "timestamp": "2023-02-01T00:00:00Z",
      "vulnerability": {"name": "CVE-2023-1111"},
      "products": [{"@id": "pkg:generic/demo@1.0.0"}],
      "status": "affected",
      "action_statement": "Upgrade demo to 1.0.1"
    }
  ]
}`

// TestPinStatementDates checks that add leaves a statement without a timestamp
// on the date it inherits, the document's timestamp, also when the document
// has a last_updated date (regression test for openvex/vexctl#532).
func TestPinStatementDates(t *testing.T) {
	docDate := time.Date(2023, 1, 1, 0, 0, 0, 0, time.UTC)
	statementDate := time.Date(2023, 2, 1, 0, 0, 0, 0, time.UTC)
	addDate := time.Date(2023, 4, 1, 0, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name        string
		lastUpdated string
	}{
		{"without last_updated", ""},
		{"with last_updated", `"last_updated": "2023-03-01T00:00:00Z",`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := vex.Parse(fmt.Appendf(nil, undatedDoc, tc.lastUpdated))
			require.NoError(t, err)

			before := doc.EffectiveStatement("pkg:generic/demo@1.0.0", "CVE-2023-1111")
			require.NotNil(t, before)
			require.Equal(t, vex.StatusAffected, before.Status)

			require.NoError(t, pinStatementDates(doc, addDate))

			for i := range doc.Statements {
				require.NotNil(t, doc.Statements[i].Timestamp)
				want := statementDate
				if doc.Statements[i].Status == vex.StatusNotAffected {
					want = docDate
				}
				require.Truef(
					t, doc.Statements[i].Timestamp.Equal(want),
					"%s statement is dated %s, want %s", doc.Statements[i].Status, doc.Statements[i].Timestamp, want,
				)
			}

			after := doc.EffectiveStatement("pkg:generic/demo@1.0.0", "CVE-2023-1111")
			require.NotNil(t, after)
			require.Equal(t, vex.StatusAffected, after.Status)
		})
	}
}

// TestPinStatementDatesRejectsLaterStatements checks that a statement dated
// after the new date is still an error.
func TestPinStatementDatesRejectsLaterStatements(t *testing.T) {
	doc, err := vex.Parse(fmt.Appendf(nil, undatedDoc, ""))
	require.NoError(t, err)

	require.Error(t, pinStatementDates(doc, time.Date(2023, 1, 15, 0, 0, 0, 0, time.UTC)))
}
