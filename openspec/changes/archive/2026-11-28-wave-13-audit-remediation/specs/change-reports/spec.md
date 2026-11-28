# Spec Delta

## ADDED Requirements

### Requirement: Sanitized RenderOptions Title and Header Fields

**ID**: REQ-REPORT-011\
**Intent**: Ensure explicit RenderOptions overrides never re-introduce SIDs or secrets into HTML or Markdown change reports.\
**Non-goals**: Changing HTML/Markdown layout structure (`REQ-REPORT-003`).

`RenderOptions` MUST redact Check Point session identifiers (`sid`) from `title` and sanitize sensitive keys and values inside `header_fields` identically to `ChangeReport`. Both HTML and Markdown report renderers MUST also enforce title and header sanitization before rendering overrides.

#### Scenario: SCN-REPORT-011-1 — Explicit RenderOptions title and header_fields redact SIDs and secrets

- **GIVEN** a caller constructs `RenderOptions(title="Report sid=secret123", header_fields={"X-chkp-sid": "secret123", "Note": "sid=abc"})`
- **WHEN** `build_change_report()` or `render_change_report()` renders HTML or Markdown output
- **THEN** neither the rendered HTML nor Markdown document SHALL contain the raw SID or secret values
- **AND** `RenderOptions` fields themselves SHALL store the sanitized values upon instantiation
