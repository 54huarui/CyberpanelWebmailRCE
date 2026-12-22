# One-Click Remote Code Execution as Root in CyberPanel Webmail

**English** · [简体中文](./README_zh.md)

In a test environment running **CyberPanel 3.0.0 (build 1)**, opening a single HTML email in CyberPanel’s built-in webmail client led to remote code execution (RCE) as `root`. The sender needed no CyberPanel account. The recipient had to be signed in and have permission to manage the affected website. Opening the message was the only interaction required.

The email triggered **stored cross-site scripting (XSS)** in Webmail. A second vulnerability, **command injection in the SSH password change feature**, allowed commands to run on the server. Both flaws arose from how CyberPanel handled untrusted input. The browser rendered the message body as trusted HTML, and the server incorporated the password into a shell command.

> **Disclosure note.** The project maintainer requested a CVE ID in August. Four months later, GitHub’s CVE Numbering Authority (CNA) had yet to assign one, so I decided to publish this report.

## 1. Stored XSS in Webmail

### How the message body reaches the browser

When the recipient opens a message, Webmail retrieves it over IMAP, extracts the HTML body, and passes it through `sanitize_html()`. The API returns the result in the `body_html` field.

```text
Message stored in the mailbox
  → Webmail retrieves the message over IMAP and parses it
  → sanitize_html() processes the HTML body
  → The API returns body_html
  → AngularJS inserts the body into the panel page
```

The sender still controls the content of `body_html` after storage, parsing, and JSON serialization. Whether a script can run depends on how the browser interprets the HTML at the last step.

### Where the filter and the browser disagree

In `webmail/services/email_parser.py`, `sanitize_html()` uses regular expressions to remove a predefined set of dangerous tags, event attributes, and URL patterns. The expressions match characters in the source text. The browser parses those characters into elements and attributes, applying HTML error recovery rules along the way.

**The browser can recognize a valid event handler even when the filter fails to recognize the attribute.** A review of the sanitized string alone can miss this difference. The resulting DOM nodes and their attributes show what the browser actually understood. A parser-based sanitizer can apply an allowlist of elements, attributes, and URL schemes to that structure. See the [OWASP XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html).

The HTML branch in `webmail/static/webmail/webmail.js` marks the API response as trusted.

```javascript
var html = data.message.body_html || '';

if (html) {
    $scope.trustedBody = $sce.trustAsHtml(html);
}
```

The template binds `trustedBody` to the message container.

```html
<div class="wm-read-body" ng-bind-html="trustedBody"></div>
```

Calling `$sce.trustAsHtml()` tells AngularJS that the caller already trusts the HTML. This leaves `sanitize_html()` responsible for removing executable content before it reaches the browser.

### Why Content Security Policy did not block the script

A separate configuration issue in `CyberCP/secMiddleware.py` affected the policy the browser received. In simplified form, the middleware assigned a value to the same response header four times.

```python
response["Content-Security-Policy"] = script_policy
response["Content-Security-Policy"] = connection_policy
response["Content-Security-Policy"] = font_policy
response["Content-Security-Policy"] = style_policy
```

Each assignment overwrote the previous value. Only the style policy reached the browser. The earlier script restrictions, which could have blocked inline event handlers, were missing. Checking the final response header reveals whether directives such as `script-src` actually reach the client. See the [OWASP Content Security Policy Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html).

### Why the XSS affected the control panel

Webmail and the control panel shared the same scheme, host, and port. The browser therefore treated them as a single origin. Requests from Webmail to the panel carried the recipient’s session cookies under the browser’s usual cookie rules. Even an `HttpOnly` cookie travels with eligible requests, although JavaScript cannot read its value.

The script ran when the recipient opened the message. There was no need to click a link in the email. The panel still checked each request against the signed-in user’s permissions.

## 2. Server-side command injection and remote code execution

### What happens after authorization

In `websiteFunctions/website.py`, `saveSSHAccessChanges()` changes the SSH password for the system account associated with a website. It first checks whether the current user can manage that website. It then reads the account name from the website record and combines it with the submitted password in a shell command.

The following pseudocode summarizes the data flow.

```python
site = get_site_from_request(request)
require_site_access(current_user, site)

account = site.system_account
password = request_data["password"]

command = build_shell_command(account, password)
privileged_executor.run(command)
```

`require_site_access()` establishes who can manage the website. The code that follows must also keep the password separate from shell syntax. The permission check can succeed exactly as intended while the shell still interprets part of the password as a command.

### Why the password field’s type mattered

A JSON field can hold a string, number, array, object, boolean, or `null`. The password change feature expected a string, but the endpoint did not enforce that type. The shared middleware applied different checks to different types and did not fully account for structured values.

The middleware inspected **the parsed JSON value**. The execution service received **a formatted command string**. A value that the middleware treated as a container could become text during command construction. As a result, the checks and the shell operated on different representations of the same input.

The underlying problem was that the password and shell syntax shared one string. In the test environment, `ProcessUtilities.executioner()` passed the command to a privileged service. Server-side evidence confirmed that the command ran as `root`.

### How the two vulnerabilities combined

```text
HTML email from an external sender
  → A signed-in recipient opens the message in Webmail
  → The script sends a request under the recipient’s panel session
  → The panel checks the recipient’s permissions for the website
  → The server incorporates the password into a shell command
  → A privileged service runs the command
```

The recipient could be a regular panel user with permission to manage the website. The XSS allowed the message to trigger actions within that user’s existing permissions. The command injection extended the impact of those actions to the server itself.

Panel access logs can establish that a request reached the password change endpoint. An HTTP `200` response alone cannot establish that a command ran as `root`. That conclusion requires separate evidence from the server, such as process records or the ownership of files created during the test.

*The original report lists CyberPanel versions up to and including 3.0.0 as affected. End-to-end testing covered CyberPanel 3.0.0 (build 1) only.*
