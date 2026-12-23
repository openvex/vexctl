/*
Copyright 2023 The OpenVEX Authors
SPDX-License-Identifier: Apache-2.0
*/

package cmd

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	gosarif "github.com/owenrumney/go-sarif/sarif"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	"github.com/openvex/go-vex/pkg/sarif"
	"github.com/openvex/go-vex/pkg/vex"

	"github.com/openvex/vexctl/pkg/ctl"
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

// invariantDoc has two product and vulnerability pairs whose effective
// statement depends on an undated statement keeping the date it inherits, and
// one pair with dated statements only. The document has a last_updated date
// later than all of them.
const invariantDoc = `{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://openvex.dev/docs/test/vex-invariant",
  "author": "Test Author",
  "timestamp": "2023-01-01T00:00:00Z",
  "last_updated": "2023-03-01T00:00:00Z",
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
    },
    {
      "vulnerability": {"name": "CVE-2023-2222"},
      "products": [{"@id": "pkg:generic/lib@2.0.0"}],
      "status": "affected",
      "action_statement": "Upgrade lib to 2.0.1"
    },
    {
      "timestamp": "2023-02-15T00:00:00Z",
      "vulnerability": {"name": "CVE-2023-2222"},
      "products": [{"@id": "pkg:generic/lib@2.0.0"}],
      "status": "fixed"
    },
    {
      "timestamp": "2023-01-10T00:00:00Z",
      "vulnerability": {"name": "CVE-2023-3333"},
      "products": [{"@id": "pkg:generic/other@3.0.0"}],
      "status": "under_investigation"
    }
  ]
}`

// datedDoc takes the document's timestamp and last_updated dates and those of
// its only statement.
const datedDoc = `{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://openvex.dev/docs/test/vex-dated",
  "author": "Test Author",
  "timestamp": "%s",
  "last_updated": "%s",
  "version": 1,
  "statements": [
    {
      "timestamp": "%s",
      "last_updated": "%s",
      "vulnerability": {"name": "CVE-2023-1111"},
      "products": [{"@id": "pkg:generic/demo@1.0.0"}],
      "status": "fixed"
    }
  ]
}`

// effective describes the statement that applies to a product and
// vulnerability, with the date it has or inherits from the document.
func effective(t *testing.T, doc *vex.VEX, product, vuln string) string {
	t.Helper()
	s := doc.EffectiveStatement(product, vuln)
	require.NotNilf(t, s, "no statement for %s and %s", product, vuln)
	date := doc.Timestamp
	if s.Timestamp != nil {
		date = s.Timestamp
	}
	return fmt.Sprintf("%s %s %q %s", s.Status, s.Justification, s.ActionStatement, date.UTC().Format(time.RFC3339))
}

// runAdd adds a statement with status fixed to a document and returns the
// document that add writes. It builds a command of its own, because add keeps
// its options between runs.
func runAdd(t *testing.T, doc, product, vuln string) ([]byte, error) {
	t.Helper()
	dir := t.TempDir()
	inPath := filepath.Join(dir, "in.openvex.json")
	outPath := filepath.Join(dir, "out.openvex.json")
	require.NoError(t, os.WriteFile(inPath, []byte(doc), 0o600))

	root := &cobra.Command{Use: appname}
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	addAdd(root)
	root.SetArgs([]string{"add", "--file", outPath, inPath, product, vuln, string(vex.StatusFixed)})
	if err := root.Execute(); err != nil {
		return nil, err
	}
	written, err := os.ReadFile(outPath)
	require.NoError(t, err)
	return written, nil
}

// filtered runs filter's code on a report with one result for each
// vulnerability and returns the vulnerabilities that are left. The document is
// parsed again for every call, because filter sorts its statements.
func filtered(t *testing.T, data []byte, vulns []string) []string {
	t.Helper()
	doc, err := vex.Parse(data)
	require.NoError(t, err)

	report := sarif.New()
	run := gosarif.NewRun("scanner", "https://example.com")
	for _, v := range vulns {
		run.AddResult(v)
	}
	report.Runs = append(report.Runs, run)

	report, err = ctl.New().Apply(report, []*vex.VEX{doc})
	require.NoError(t, err)

	left := make([]string, 0, len(vulns))
	for _, res := range report.Runs[0].Results {
		left = append(left, *res.RuleID)
	}
	return left
}

// TestAddKeepsUntouchedEffectiveStatements checks an invariant of add: for
// every product and vulnerability pair in the input, the effective statement
// is the same before and after add, unless the added statement is about that
// pair (regression test for openvex/vexctl#532). The same has to hold for what
// filter leaves in a report. Filter goes by the vulnerability alone, so there
// the comparison leaves out the vulnerability of the added statement.
func TestAddKeepsUntouchedEffectiveStatements(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "2023-04-01T00:00:00Z")

	for _, tc := range []struct {
		name, product, vuln string
	}{
		{"unrelated pair", "pkg:generic/unrelated@9.0.0", "CVE-2023-9999"},
		{"existing pair", "pkg:generic/demo@1.0.0", "CVE-2023-1111"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, err := vex.Parse([]byte(invariantDoc))
			require.NoError(t, err)

			written, err := runAdd(t, invariantDoc, tc.product, tc.vuln)
			require.NoError(t, err)
			after, err := vex.Parse(written)
			require.NoError(t, err)

			pairs := map[[2]string]struct{}{}
			for i := range before.Statements {
				for _, p := range before.Statements[i].Products {
					pairs[[2]string{p.ID, string(before.Statements[i].Vulnerability.Name)}] = struct{}{}
				}
			}
			require.Len(t, pairs, 3)

			for pair := range pairs {
				got := effective(t, after, pair[0], pair[1])
				if pair[0] == tc.product && pair[1] == tc.vuln {
					require.Equalf(t, "fixed  \"\" 2023-04-01T00:00:00Z", got, "added pair %v", pair)
					continue
				}
				require.Equalf(t, effective(t, before, pair[0], pair[1]), got, "untouched pair %v", pair)
			}

			untouched := []string{}
			for pair := range pairs {
				if pair[1] != tc.vuln {
					untouched = append(untouched, pair[1])
				}
			}
			require.Equal(
				t, filtered(t, []byte(invariantDoc), untouched), filtered(t, written, untouched),
				"results left by filter",
			)
		})
	}
}

// TestAddChangesNothingElse checks the whole document that add writes: the
// version, the last_updated date, the dates that undated statements inherit
// and the new statement at the end are all that differs from the input.
func TestAddChangesNothingElse(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "2023-04-01T00:00:00Z")
	addDate := time.Date(2023, 4, 1, 0, 0, 0, 0, time.UTC)

	want, err := vex.Parse([]byte(invariantDoc))
	require.NoError(t, err)
	want.Version = 4
	want.LastUpdated = &addDate
	for i := range want.Statements {
		if want.Statements[i].Timestamp == nil {
			want.Statements[i].Timestamp = want.Timestamp
		}
	}

	written, err := runAdd(t, invariantDoc, "pkg:generic/unrelated@9.0.0", "CVE-2023-9999")
	require.NoError(t, err)
	got, err := vex.Parse(written)
	require.NoError(t, err)

	require.Len(t, got.Statements, len(want.Statements)+1)
	added := got.Statements[len(want.Statements)]
	require.Equal(t, vex.StatusFixed, added.Status)
	require.True(t, added.Matches("CVE-2023-9999", "pkg:generic/unrelated@9.0.0", nil))

	got.Statements = got.Statements[:len(want.Statements)]
	require.Equal(t, want, got)
}

// TestAddDates checks each date in the document against the date of the new
// statement: the same date is accepted and a later one is an error.
func TestAddDates(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "2023-04-01T00:00:00Z")
	const earlier = "2023-01-01T00:00:00Z"

	for i, name := range []string{
		"document timestamp", "document last_updated", "statement timestamp", "statement last_updated",
	} {
		for date, accepted := range map[string]bool{
			"2023-04-01T00:00:00Z": true,
			"2023-04-01T00:00:01Z": false,
		} {
			t.Run(name+" "+date, func(t *testing.T) {
				dates := []any{earlier, earlier, earlier, earlier}
				dates[i] = date
				_, err := runAdd(t, fmt.Sprintf(datedDoc, dates...), "pkg:generic/unrelated@9.0.0", "CVE-2023-9999")
				if accepted {
					require.NoError(t, err)
				} else {
					require.ErrorContains(t, err, "date cannot be")
				}
			})
		}
	}
}
