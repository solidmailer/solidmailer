# Changelog

## Unreleased

- Add an optional separate management password, disabled by default, configurable in
  Administration → Security → Management access and through the local
  `solidmailer management-access` CLI. The `/admin/` portal and administration API
  share the gate on every HTTPS listener. Administrator account login is still required.
- Add revocable, time-limited management cookies and local CLI recovery when the
  additional management password is lost.
- Offer an unlock action when management access expires in an already-open panel.
- Clear management access cookies during offline database recovery while preserving
  the configured gate credentials.
- Correct browser API authentication challenges so the normal sign-in screen does
  not cause an unexpected browser Basic Auth prompt. Native JMAP and DAV authentication
  continues to use its existing challenge.
- Preserve older administration hash links by sending them to `/admin/`.

These changes have not been released. The current published release is v0.0.2.
