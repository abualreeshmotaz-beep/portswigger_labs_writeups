# CSRF Where Token Validation Depends On Token Being Present

**Lab:** CSRF where token validation depends on token being present (Practitioner)
**Category:** Cross-Site Request Forgery (CSRF)

## Problem
The email change functionality (`/my-account/change-email`) validates the
`csrf` token parameter **only if it is present in the request**. If the
`csrf` parameter is removed from the request entirely (rather than left
blank or tampered with), the server skips validation and processes the
request anyway.

## Analysis
For a CSRF attack to be possible, three conditions need to hold:
- **A relevant action:** changing a user's email address
- **Cookie-based session handling:** the session is identified purely by
  the `session` cookie, sent automatically by the browser
- **No unpredictable request parameters the attacker can't guess:** the
  `csrf` token is not actually mandatory — the server only checks it when
  it's included at all

## Discovery
1. Logged in with `wiener:peter` and submitted the "Update email" form
   through Burp's browser, capturing the resulting POST request in
   Proxy history.
2. Sent the request to Burp Repeater.
3. Tampered with the `csrf` parameter value and resent — the request was
   **rejected**, confirming the token is checked when present.
4. Deleted the `csrf` parameter entirely from the request body and
   resent it — the request was **accepted**, confirming the server only
   validates the token if it exists in the request at all.

## Exploitation
Built an auto-submitting HTML form for the email-change endpoint that
simply omits the `csrf` parameter:

```html
<html>
<body>
<h1>Hello World!</h1>
<iframe style="display:none" name="csrf-iframe"></iframe>
<form action="https://target-acc61fc61e3d7e1e800e3f9d001500fa.web-security-academy.net/my-account/change-email"
      method="post" id="csrf-form" target="csrf-iframe">
<input type="hidden" name="email" value="test5@test.ca">
</form>
<script>document.getElementById("csrf-form").submit()</script>
</body>
</html>
```

Key details:
- The form stays `method="post"` — no need to change method like the
  previous lab, since this one's flaw is about parameter presence, not
  request method.
- No `csrf` input field is included at all — the fix here was simpler
  than lab 2, because the vulnerability is the absence-check bypass
  rather than a method-based bypass.
- `target="csrf-iframe"` keeps the submission invisible to the victim.

## Proof of Concept
1. Pasted the HTML into the exploit server's Body field and clicked
   **Store**.
2. Verified it worked on my own account via **View exploit**, confirming
   in the resulting request/response that the email changed despite no
   csrf parameter being sent.
3. Changed the email value to one not already associated with an
   existing account.
4. Stored the exploit again and clicked **Deliver to victim** — the
   victim's email address was changed, confirming the lab objective.

## Note
Didn't have Burp Suite Professional for the built-in "Generate CSRF PoC"
feature, so the exploit HTML was built manually following the same
template used for labs 1 and 2 (hidden iframe + auto-submitting form).

## Remediation
- Treat a **missing** CSRF token the same as an **invalid** one — reject
  the request in both cases rather than only checking the token when
  it's present.
- Apply CSRF validation as a mandatory server-side check on every
  state-changing endpoint, not an optional one that depends on client
  input structure.
- Set the session cookie with `SameSite=Lax` or `SameSite=Strict` as a
  defense-in-depth layer.
- Use a well-tested CSRF protection library/framework feature rather
  than custom token-presence logic, to avoid this class of bypass.
