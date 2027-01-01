# Release Notes

Je Version eine Datei `<Version>.md`, z. B. `1.0.0.md`. `build.ps1` legt sie als
`RELEASE-NOTES.md` in das signierte Releasearchiv; gateOS zeigt sie vor einem
Update in der Weboberfläche an, erst nach der Signaturprüfung. Ein Release ohne
diese Datei bricht der Bau ab.

Jede Datei enthält den Satz: „patchGate basiert auf OpenBSD und ist nicht mit dem
OpenBSD-Projekt verbunden.“
