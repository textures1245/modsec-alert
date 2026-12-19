# legit-traffic: real Onebox requests that must keep working after the patch
# (each one was a reported FP or a business flow). 200 = reached the backend.
journey_legit_traffic() {
  box_up legacy || return 2
  local out
  out="$(bx 'cd /tmp && bash p.sh >/dev/null 2>&1; echo "EXIT=$?"')"
  check "install ok" "EXIT=0" "$out"
  bx "PAD=\$(head -c 500000 /dev/zero | tr '\\0' A); printf '{\"pad\":\"%s\",\"name\":\"report.pdf\"}' \"\$PAD\" > /tmp/mid.json
      head -c 20000000 /dev/urandom > /tmp/20m.bin; head -c 2000000 /dev/urandom > /tmp/2m.bin" >/dev/null

  check "500KB clean JSON" 200 "$(http -H 'Content-Type: application/json' --data-binary @/tmp/mid.json http://localhost:8080/api/v2/x)"
  check "WebDAV PROPFIND (allowed methods)" 200 "$(http -X PROPFIND http://localhost:8080/business-drive/folder/)"
  check "OnlyOffice parentOrigin URL (934110)" 200 "$(http 'http://localhost:8080/onlyofficeds/web-apps/app.html?parentOrigin=http://localhost:3000')"
  check "Thai cost-estimate path json.path_file (932370)" 200 "$(http -H 'Content-Type: application/json' -d '{"path_file":"a/Estimate&Control/b"}' http://localhost:8080/api/v2/activity)"
  # PV-2026-10-33: " & Replace" trips 932235 once per matched field, so two fields = 10 (>7).
  local amp='{"path_file":"MK/QT-260832 Clean Dust Line SAN1-24A401 & Replace Gasket SAN1-22R201_IRPC.xlsx","file_path_real":"MK/QT-260832 Clean Dust Line SAN1-24A401 & Replace Gasket SAN1-22R201_IRPC.xlsx"}'
  check "filename 'A & Replace B' on listed fields (932235)" 200 "$(http -H 'Content-Type: application/json' -d "$amp" http://localhost:8080/api/v2/activity)"
  check "  control: same text on unlisted fields is still blocked (932235 exclusion is field-scoped)" 403 "$(http -H 'Content-Type: application/json' -d '{"note_a":"x & Replace y","note_b":"x & Replace y"}' http://localhost:8080/api/v2/activity)"
  # PV-2026-10-39: dotted Java package name trips 944130 once per matched field, so two fields = 10 (>7).
  local jv='{"path_file":"DMAP/OVP/OVP/plugins/org.apache.commons.discovery_0.2.0.v200806030120/","file_name":"org.apache.commons.discovery_0.2.0.v200806030120"}'
  check "mkcol Java library folder on listed fields (944130)" 200 "$(http -H 'Content-Type: application/json' -d "$jv" http://localhost:8080/api/v2/activity)"
  check "  control: same text on unlisted fields is still blocked (944130 exclusion is field-scoped)" 403 "$(http -H 'Content-Type: application/json' -d '{"note_a":"org.apache.commons.discovery","note_b":"org.apache.commons.discovery"}' http://localhost:8080/api/v2/activity)"
  # PV-2026-10-39: mapdrive/data body carries a Java-style name; 944130 also scans REQUEST_BODY.
  local mp='{"path":"DMAP/OVP/plugins/org.apache.commons.discovery_0.2.0/","file_name":"org.apache.commons.discovery_0.2.0"}'
  check "mapdrive/data body with Java-style folder name (944130 on REQUEST_BODY)" 200 "$(http -H 'Content-Type: application/json' -d "$mp" http://localhost:8080/onebox-dedicate/api/v1/mapdrive/data)"
  check "  control: same body on another endpoint is blocked (REQUEST_BODY exclusion is scoped)" 403 "$(http -H 'Content-Type: application/json' -d "$mp" http://localhost:8080/api/v2/other)"
  # PV-2026-10-39: folder names that read as shell code (932160), on listed fields only.
  local sh='{"file_info":{"full_path":"it/intranet backup/xampp/cgi-bin/printenv /bin/bash"},"path_file":"it/intranet backup/xampp/cgi-bin/printenv /bin/bash"}'
  check "folder name 'xampp/cgi-bin/printenv /bin/bash' on listed fields (932160)" 200 "$(http -H 'Content-Type: application/json' -d "$sh" http://localhost:8080/api/v2/events)"
  check "  control: same text on unlisted fields is still blocked (932160 exclusion is field-scoped)" 403 "$(http -H 'Content-Type: application/json' -d '{"note_a":"xampp/cgi-bin/printenv /bin/bash","note_b":"xampp/cgi-bin/printenv /bin/bash"}' http://localhost:8080/api/v2/events)"
  check "centrifugo data.array_1.file_path_real (932370)" 200 "$(http -H 'Content-Type: application/json' -d '{"data":[{"file_path_real":"x"},{"file_path_real":"a/Estimate&Control/b"}]}' http://localhost:8080/onebox-centrifugo/api/publish)"
  # Trips 942100 + 942160 (5+5): only 942100 is excluded on this field, so it
  # scores 5 (< threshold 7) here and 10 elsewhere -- proves the exclusion is scoped.
  local sq="{\"header_info\":{\"Doc_remark1\":\"1' AND sleep(5)#\"}}"
  check "check_duplicate_inbox Doc_remark1 SQL-ish text (942100 excluded)" 200 "$(http -H 'Content-Type: application/json' -d "$sq" http://localhost:8080/onebox_uploads/api/check_duplicate_inbox)"
  check "  control: same body on another endpoint is blocked (exclusion is scoped)" 403 "$(http -H 'Content-Type: application/json' -d "$sq" http://localhost:8080/api/v2/other)"
  check "business-drive octet-stream PUT 20MB (rclone/WebDAV)" 200 "$(http -X PUT -H 'Content-Type: application/octet-stream' --data-binary @/tmp/20m.bin http://localhost:8080/business-drive/f/x.bin)"
  # 934190 alone scores 5 (< 7); two localhost URLs = 10, so the exclusion decides 200 vs 403.
  local mf='{"start_url":"http://localhost/admin/","scope":"http://localhost/","icons":[{"src":"http://localhost/a/logo.png"}]}'
  check "business-drive PUT manifest.json, localhost in start_url/scope/icons (934190)" 200 "$(http -X PUT -H 'Content-Type: application/json' -d "$mf" http://localhost:8080/business-drive/i/admin/manifest.json)"
  check "  control: same body on another endpoint is blocked (934190 exclusion is scoped)" 403 "$(http -X PUT -H 'Content-Type: application/json' -d "$mf" http://localhost:8080/api/v2/other)"
  check "multipart upload 2MB" 200 "$(http -F file=@/tmp/2m.bin http://localhost:8080/api/v2/upload)"
  check "multipart upload 20MB denied (>13MB, by design PV-2026-10-16)" '!200' "$(http -F file=@/tmp/20m.bin http://localhost:8080/api/v2/upload)"
}
