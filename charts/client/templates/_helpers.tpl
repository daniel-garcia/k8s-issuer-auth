{{- define "client.fullname" -}}
{{ .Release.Name }}
{{- end -}}

{{- define "client.labels" -}}
app.kubernetes.io/name: k8s-issuer-auth-client
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "client.selectorLabels" -}}
app.kubernetes.io/name: k8s-issuer-auth-client
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
