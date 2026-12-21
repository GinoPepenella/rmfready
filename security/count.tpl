{{- range . }}{{ .Target }} ({{ .Type }}): {{ len .Packages }} packages, {{ len .Vulnerabilities }} vulnerabilities, {{ len .Secrets }} secrets
{{ range .Vulnerabilities }}  {{ .Severity }} {{ .VulnerabilityID }} {{ .PkgName }} {{ .InstalledVersion }} fixed in {{ .FixedVersion }}: {{ .Title }}
{{ end }}{{ range .Secrets }}  {{ .Severity }} {{ .RuleID }} line {{ .StartLine }}: {{ .Title }}
{{ end }}{{ else }}nothing found
{{ end }}
