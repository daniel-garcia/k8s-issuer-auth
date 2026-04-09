{{- define "server.fullname" -}}
{{ .Release.Name }}
{{- end -}}

{{- define "server.labels" -}}
app.kubernetes.io/name: k8s-issuer-auth-server
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "server.selectorLabels" -}}
app.kubernetes.io/name: k8s-issuer-auth-server
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
