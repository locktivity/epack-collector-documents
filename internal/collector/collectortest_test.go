package collector

import (
	"net/http"
	"slices"
	"testing"

	"github.com/locktivity/epack-collector-documents/internal/locktivity"
	"github.com/locktivity/epack/componentsdk"
	"github.com/locktivity/epack/componentsdk/collectortest"
)

// kitCleanExpect pins the document with no file yet: its entry stays in the
// index with no file.
var kitCleanExpect = map[string]map[string]any{DocumentIndexPackPath: {
	"/documents/3/name": "Incident response plan",
	"/documents/3/file": nil,
}}

// kitTamperedExpect pins the tampered scenario: the access control policy
// keeps its entry without its files, and the documents around it ship.
var kitTamperedExpect = map[string]map[string]any{DocumentIndexPackPath: {
	"/documents/0/file/path": "artifacts/documents/doc_1/acme-soc2-2025.pdf",
	"/documents/1/name":      "Access control policy",
	"/documents/1/file":      nil,
	"/documents/1/text":      nil,
	"/documents/2/file/path": "artifacts/documents/doc_3/vendor-inventory.xlsx",
}}

// kitSemantics declares the snapshot request's 404, which Locktivity sends
// for an account without the Documents feature or a pipeline outside the
// account. Either is the customer's to fix.
var kitSemantics = []collectortest.Semantic{{
	Operation:     locktivity.OpCreateSnapshot,
	Fault:         "404",
	Meaning:       "no Documents feature, or the pipeline is not in the account",
	ExpectFailure: componentsdk.CodeConfigInvalid,
}}

// The clean scenario signs in with client credentials: that sign-in calls
// every operation, and the fault matrix runs on the clean scenario alone.
// Scenarios with the token Locktivity brokers for managed pipelines override
// the credentials and send no pipeline_id.
func TestCollectorKit(t *testing.T) {
	signedIn := func(responses []collectortest.Response) []collectortest.Response {
		return append([]collectortest.Response{kitTokenResponse()}, responses...)
	}
	tokenError := func(status int, body string) []collectortest.Response {
		return []collectortest.Response{{Method: http.MethodPost, URL: kitTokenURL, Status: status, Body: body}}
	}
	brokeredSecrets := map[string]string{locktivity.EnvDocumentsToken: kitToken}
	brokeredConfig := map[string]any{configPipelineID: ""}

	collectortest.Run(t, collectortest.Suite{
		Spec:   kitSpec(),
		Run:    Run,
		Config: map[string]any{configRunKey: kitRunKey, configPipelineID: kitPipelineID},
		Secrets: map[string]string{
			locktivity.EnvClientID:     kitClientID,
			locktivity.EnvClientSecret: kitClientSecret,
		},
		Scenarios: []collectortest.Scenario{
			{Name: "clean", Responses: signedIn(kitResponses(kitLibrary())), Expect: kitCleanExpect},
			{
				Name:          "client rejected",
				ExpectFailure: componentsdk.CodeAuthFailed,
				Responses:     tokenError(http.StatusUnauthorized, `{"error":"invalid_client","error_description":"Client authentication failed due to unknown client."}`),
			},
			{
				Name:          "application without the client credentials grant",
				ExpectFailure: componentsdk.CodePermissionDenied,
				Responses:     tokenError(http.StatusBadRequest, `{"error":"unauthorized_client","error_description":"The client is not authorized to perform this request using this method."}`),
			},
			{
				Name:          "scope not granted",
				ExpectFailure: componentsdk.CodePermissionDenied,
				Responses:     tokenError(http.StatusBadRequest, `{"error":"invalid_scope","error_description":"The requested scope is invalid, unknown, or malformed."}`),
			},
			{
				Name:          "token endpoint unavailable",
				ExpectFailure: componentsdk.CodeVendorError,
				Responses:     tokenError(http.StatusServiceUnavailable, `<html>Service Unavailable</html>`),
			},
			{
				Name: "brokered token", Config: brokeredConfig, Secrets: brokeredSecrets,
				Responses: kitResponses(kitLibrary()), Expect: kitCleanExpect,
			},
			{
				Name: "brokered token rejected", Config: brokeredConfig, Secrets: brokeredSecrets,
				ExpectFailure: componentsdk.CodeAuthFailed,
				Responses: []collectortest.Response{{
					Method: http.MethodPost, URL: kitSnapshotURL, Status: http.StatusUnauthorized,
					Body: `{"errors":["Unauthorized"],"code":"UNAUTHORIZED"}`,
				}},
			},
			{
				Name:          "pipeline without the Documents collector",
				ExpectFailure: componentsdk.CodeConfigInvalid,
				Responses: signedIn([]collectortest.Response{{
					Method: http.MethodPost, URL: kitSnapshotURL, Status: http.StatusUnprocessableEntity,
					Body: `{"errors":["Pipeline has no documents collector"],"code":"VALIDATION_ERROR"}`,
				}}),
			},
			{Name: "empty library", Responses: signedIn(kitResponses(nil))},
			{Name: "a download fails its checksum", Responses: signedIn(kitTampered()), Expect: kitTamperedExpect},
		},
		Required:    []string{locktivity.OpCreateToken, locktivity.OpCreateSnapshot},
		Semantics:   kitSemantics,
		Operations:  kitOperations,
		Waivers:     kitWaivers(),
		Populations: kitPopulations,
		Omissions:   kitOmissions,
	})
}

// kitSpec is the collector's spec with the library's document types added to
// Writes. A metadata file's schema ID is its document's type in Locktivity,
// so the spec cannot list them ahead of time. The index and text schemas stay
// checked against the spec's own list.
func kitSpec() componentsdk.CollectorSpec {
	spec := Spec("test", "collectortest")
	for _, d := range kitLibrary() {
		if d.documentType != "" && !slices.Contains(spec.Writes, d.documentType) {
			spec.Writes = append(spec.Writes, d.documentType)
		}
	}
	return spec
}

const kitWaiverExpires = "2027-12-10"

// kitPopulations is the library list: a snapshot of an empty library has
// no documents.
var kitPopulations = []collectortest.Population{{
	Operation: locktivity.OpCreateSnapshot,
	List:      "/documents",
	Reason:    "The snapshot lists every document in the pipeline's library, so an empty list is an empty library.",
}}

// kitOmissions are the download URLs the snapshot sends as null for a file
// the document does not have: Locktivity's DocumentSnapshot serializer mints
// a URL only for a servable version's file and rendered source.
var kitOmissions = []collectortest.Omission{
	{Operation: locktivity.OpCreateSnapshot, Field: "/documents/*/file_url", Reason: "A null file_url means the document has no servable file yet. The index then has no file pointer, and the run lists the document under No file yet."},
	{Operation: locktivity.OpCreateSnapshot, Field: "/documents/*/source_url", Reason: "A null source_url means the document's file was not rendered from a source, so there is no source file to point to."},
}

// kitWaivers are the checks both suites soften.
func kitWaivers() []collectortest.Waiver {
	// Each download is a file whose bytes must match the snapshot's
	// checksum, so the order of its lists is fixed.
	const ordered = "Each download is a file whose bytes must match the snapshot's checksum, so the snapshot fixes the order of the files it lists."
	return []collectortest.Waiver{
		{Check: collectortest.WaiveRecording, Subject: "documents", Reason: "epack-collector-sandboxes has no sandbox for this collector yet: it reads a Locktivity account's document library, and no test account's snapshot has been recorded.", Expires: kitWaiverExpires},
		{Check: collectortest.WaiveInsensitive, Subject: locktivity.OpCreateToken, Reason: "This call is the sign-in. Its answer decides only whether the run starts and which token later calls send, so no value in the artifacts changes with it.", Expires: kitWaiverExpires},
		{Check: collectortest.WaiveOrdered, Subject: locktivity.FileDownload.Name, Reason: ordered, Expires: kitWaiverExpires},
		{Check: collectortest.WaiveOrdered, Subject: locktivity.SourceDownload.Name, Reason: ordered, Expires: kitWaiverExpires},
		{Check: collectortest.WaiveOrdered, Subject: locktivity.TextDownload.Name, Reason: ordered, Expires: kitWaiverExpires},
	}
}

// TestCollectorKitUnderAnotherName runs the clean scenario configured as
// policies. The index, the pointers in it and every file then sit under
// artifacts/policies, and the index still matches its schema.
func TestCollectorKitUnderAnotherName(t *testing.T) {
	collectortest.Run(t, collectortest.Suite{
		Name:   "policies",
		Spec:   kitSpec(),
		Run:    Run,
		Config: map[string]any{configRunKey: kitRunKey, configPipelineID: kitPipelineID},
		Secrets: map[string]string{
			locktivity.EnvClientID:     kitClientID,
			locktivity.EnvClientSecret: kitClientSecret,
		},
		Scenarios: []collectortest.Scenario{
			{Name: "clean", Responses: append([]collectortest.Response{kitTokenResponse()}, kitResponses(kitLibrary())...), Expect: map[string]map[string]any{DocumentIndexPackPath: {
				"/documents/0/file/path": "artifacts/policies/doc_1/acme-soc2-2025.pdf",
				"/documents/3/file":      nil,
			}}},
		},
		Required:    []string{locktivity.OpCreateToken, locktivity.OpCreateSnapshot},
		Semantics:   kitSemantics,
		Operations:  kitOperations,
		Waivers:     kitWaivers(),
		Populations: kitPopulations,
		Omissions:   kitOmissions,
	})
}
