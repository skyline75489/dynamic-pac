{{- define "dynamic-pac.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "dynamic-pac.fullname" -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "dynamic-pac.labels" -}}
app.kubernetes.io/name: {{ include "dynamic-pac.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "dynamic-pac.selectorLabels" -}}
app.kubernetes.io/name: {{ include "dynamic-pac.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "dynamic-pac.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "dynamic-pac.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- /*
Image reference: werf pushes to 192.168.1.3:5000/library/dynamic-pac, but the
nodes reach zot through the docker.io mirror, which serves the same path, so
only the host changes. `index` because a hyphen is not a legal template field.
*/}}
{{- define "dynamic-pac.image" -}}
{{- $path := regexReplaceAll "^[^/]+/(.+)$" (index .Values.werf.image "dynamic-pac") "${1}" -}}
docker.io/{{ $path }}
{{- end -}}
