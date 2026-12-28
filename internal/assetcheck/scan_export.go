package assetcheck

func ScanResponse(body, contentType string) []map[string]any {
	return scanSecrets(body, contentType)
}
