package assetintel

var (
	MaxHosts          = envInt("SISRC_ASSETINTEL_MAX_HOSTS", 32)
	MaxKeywords       = 16
	MaxSeconds        = float64(envInt("SISRC_ASSETINTEL_MAX_SECONDS", 240))
	MaxBody           = 96 * 1024
	MaxHops           = 3
	MaxExtraFetch     = 4
	MaxLeads          = envInt("SISRC_ASSETINTEL_MAX_LEADS", 40)
	PassiveProbeLimit = envInt("SISRC_ASSETINTEL_PASSIVE_PROBE_LIMIT", 128)
)

var (
	SubdomainEnumRoots        = envInt("SISRC_ASSETINTEL_ENUM_ROOTS", 4)
	SubdomainEnumPerRoot      = envInt("SISRC_ASSETINTEL_ENUM_PER_ROOT", 10000)
	SubdomainEnumLimit        = envInt("SISRC_ASSETINTEL_ENUM_LIMIT", 10000)
	SubdomainEnumResults      = envInt("SISRC_ASSETINTEL_ENUM_RESULTS", 128)
	SubdomainEnumStageSeconds = float64(envInt("SISRC_ASSETINTEL_ENUM_SECONDS", 120))
)

const (
	ICPMaxLookups        = 3
	ICPMaxDomains        = 8
	ICPProbeLimit        = 3
	ICPCompanyMaxDomains = 4
	ICPCompanyItems      = 8
	ICPCacheTTL          = 300.0
)

const (
	StoreSearchLimit = 8
	StoreDetailLimit = 3
)

const JobKeep = 20

const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
	"(KHTML, like Gecko) Chrome/124.0 Safari/537.36"
