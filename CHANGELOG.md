# Changelog

## [0.3.0] — 2027-01-01

### Breaking

- Token verification requires a project ID. With no `projectId(...)` and no `AUTHIO_PROJECT_ID`, `sessions.verify` and `verifier().verify` throw `AuthioError` with code `config_error` instead of logging a warning and accepting tokens from any Authio project. Set `projectId` or `AUTHIO_PROJECT_ID`. To opt out on purpose, call `allowAnyProject(true)`.
