package assetcheck

import "context"

// This file is the SISRC adaptation layer. In AISRC the assetcheck engine talked
// directly to *store.DB. Here we depend on a small Store interface so the engine
// stays portable; internal/server provides the PostgreSQL implementation backed
// by the asset_check_* tables.

type AssetSetPort struct {
	ID          int64
	Host        string
	Port        int
	Proto       string
	Service     string
	Fingerprint string
	Banner      string
	HTTPStatus  int
}

type AssetSetSubdomain struct {
	ID     int64
	Host   string
	IPs    string
	Source string
}

type AssetSetEndpoint struct {
	ID             int64
	Host           string
	Port           int
	Proto          string
	Path           string
	Method         string
	Source         string
	HTTPStatus     int
	Note           string
	RespCtype      string
	RespSize       int
	RespTruncated  int
	RedirectTo     string
	RedirectStatus int
	RDSize         int
	RDCtype        string
	SecretsJSON    string
	SecretsScanned bool
}

type AssetSetItem struct {
	Host        string
	URL         string
	Source      string
	Reach       string
	HTTPStatus  int
	Kind        string
	Title       string
	Server      string
	ContentType string
	Bytes       int
	ElapsedMS   int
	Score       int
	Signals     []string
	Verified    bool
	AISuggested bool
}

type AssetSetPortWrite struct {
	Host        string
	Port        int
	Proto       string
	Service     string
	Fingerprint string
	Banner      string
	HTTPStatus  int
}

type AssetSetSubdomainWrite struct {
	Host   string
	IPs    string
	Source string
}

type AssetSetEndpointWrite struct {
	Host           string
	Port           int
	Proto          string
	Path           string
	Method         string
	Source         string
	HTTPStatus     int
	Note           string
	RespHead       string
	RespBody       string
	RespSize       int
	RespCtype      string
	RespTruncated  int
	RespAt         float64
	RedirectTo     string
	RedirectStatus int
	RDHead         string
	RDBody         string
	RDSize         int
	RDCtype        string
	RDTruncated    int
	RDAt           float64
	SecretsJSON    string
	SecretsAt      float64
}

// Store is the persistence contract the engine needs. sid is a scope/set id;
// in SISRC it is the numeric id of an assetfind job's scan set.
type Store interface {
	Settings(ctx context.Context) map[string]string
	WordDict(ctx context.Context, key string, normalize bool) []string

	// Job persistence (SISRC adaptation): lets a finished job survive restart.
	SaveJobStart(ctx context.Context, job *Job) error
	SaveJobFinish(ctx context.Context, job *Job) error

	AssetSetItems(ctx context.Context, sid int64, verifiedOnly bool) ([]AssetSetItem, error)
	AssetSetPorts(ctx context.Context, sid int64) ([]AssetSetPort, error)
	AssetSetEndpoints(ctx context.Context, sid int64) ([]AssetSetEndpoint, error)

	AssetSetSaveSubdomains(ctx context.Context, sid int64, items []AssetSetSubdomainWrite, scanAt float64) (int, error)
	AssetSetSavePorts(ctx context.Context, sid int64, items []AssetSetPortWrite, scanAt float64, hosts []string) (int, error)
	AssetSetSaveEndpoints(ctx context.Context, sid int64, hosts []string, items []AssetSetEndpointWrite, scanAt float64) (int, error)
	AssetfindUpdateFromPorts(ctx context.Context, jobID string, sid int64) (int64, error)
}
