# Secure Code Review: DVWA XSS (Stored) Module

This review covers four files from DVWA's **XSS Stored** module: `low.php`, `medium.php`, `high.php`, and `impossible.php`. Each file is examined line by line. For each one, the review explains what the code intends to do and identifies where it fails.

---

## `low.php`: No Input Sanitization

This file applies no effective security controls.

```php
<?php

if( isset( $_POST[ 'btnSign' ] ) ) { // Checks whether the form was submitted
	// Get input
	$message = trim( $_POST[ 'mtxMessage' ] ); // Reads the message text and trims outer whitespace
	$name    = trim( $_POST[ 'txtName' ] ); // Reads the name and trims outer whitespace

	// Sanitize message input
	$message = stripslashes( $message ); // Removes backslashes (legacy magic_quotes handling)
	$message = ((isset($GLOBALS["___mysqli_ston"]) && is_object($GLOBALS["___mysqli_ston"])) ? mysqli_real_escape_string($GLOBALS["___mysqli_ston"], $message ) : ...); // Escapes SQL special characters only. Does not protect against XSS.

	// Sanitize name input
	$name = ((isset($GLOBALS["___mysqli_ston"]) && is_object($GLOBALS["___mysqli_ston"])) ? mysqli_real_escape_string($GLOBALS["___mysqli_ston"], $name ) : ...); // SQL escaping only

	// Update database
	$query  = "INSERT INTO guestbook ( comment, name ) VALUES ( '$message', '$name' );"; // Builds the INSERT query from user input
	$result = mysqli_query($GLOBALS["___mysqli_ston"], $query ) or die( '<pre>' . ((is_object($GLOBALS["___mysqli_ston"])) ? mysqli_error($GLOBALS["___mysqli_ston"]) : ...) . '</pre>' ); // Executes the query. Raw SQL errors are displayed on failure.
}
?>
```

The comments refer to "sanitizing" the input, but `mysqli_real_escape_string()` only protects against SQL injection. It escapes characters such as `'`, `"`, and `\` so the SQL query is not broken. It does nothing to prevent XSS. A payload such as `<script>alert(1)</script>` contains no SQL special characters, so it is stored in the `guestbook` table unchanged and rendered to every visitor who views the page.

**Exploit:** Submit the following in the message or name field:

```html
<script>alert(document.cookie)</script>
```

Every user who loads the guestbook runs the payload. This is **stored XSS**: it persists in the database, affects every visitor, and requires no interaction beyond viewing the page.

**Additional issues:**

- `or die(mysqli_error(...))` exposes raw SQL error messages to the user. This is an information disclosure risk, since attackers can learn the database schema from the errors.
- There is no CSRF token, no output encoding, and no input validation.

**Verdict:** **Critical.** Both fields are vulnerable to stored XSS.

---

## `medium.php`: Partial Sanitization

This file applies more controls than `low.php`, but the name field remains vulnerable.

```php
<?php

if( isset( $_POST[ 'btnSign' ] ) ) {
	// Get input
	$message = trim( $_POST[ 'mtxMessage' ] );
	$name    = trim( $_POST[ 'txtName' ] );

	// Sanitize message input
	$message = strip_tags( addslashes( $message ) ); // Strips HTML tags, then adds backslashes
	$message = ((isset($GLOBALS["___mysqli_ston"]) && is_object($GLOBALS["___mysqli_ston"])) ? mysqli_real_escape_string($GLOBALS["___mysqli_ston"], $message ) : ...); // SQL escaping
	$message = htmlspecialchars( $message ); // Encodes HTML entities. This blocks XSS for the message field.

	// Sanitize name input
	$name = str_replace( '<script>', '', $name ); // Blacklist: removes the exact, case-sensitive string "<script>"
	$name = ((isset($GLOBALS["___mysqli_ston"]) && is_object($GLOBALS["___mysqli_ston"])) ? mysqli_real_escape_string($GLOBALS["___mysqli_ston"], $name ) : ...); // SQL escaping only

	// Update database
	$query  = "INSERT INTO guestbook ( comment, name ) VALUES ( '$message', '$name' );"; // Builds the query
	$result = mysqli_query($GLOBALS["___mysqli_ston"], $query ) or die( '<pre>' . ... . '</pre>' ); // Executes the query
}
?>
```

**Message field:** The message receives several layers of processing: `strip_tags()`, `addslashes()`, `mysqli_real_escape_string()`, and `htmlspecialchars()`. The final step converts `<` to `&lt;` and `>` to `&gt;`, so any `<script>` tag is displayed as text and not executed. The message field is protected against XSS.

**Name field:** The name field is protected only by `str_replace('<script>', '', $name)`. This is a blacklist of one exact, case-sensitive string, and it does not provide meaningful protection.

**Why blacklists fail:** A blacklist must anticipate every dangerous input, and attackers can usually find one it does not cover. Examples:

```html
<!-- 1. A different tag -->
<img src=x onerror=alert(1)>

<!-- 2. str_replace is case-sensitive -->
<Script>alert(1)</Script>

<!-- 3. Nested tag: the replacement removes the inner tag and leaves a valid outer one -->
<scr<script>ipt>alert(1)</script>

<!-- 4. SVG payload with no "script" string -->
<svg onload=alert(1)>

<!-- 5. Body event handler -->
<body onload=alert(document.cookie)>
```

The name field stores and renders these payloads unescaped, which makes it vulnerable to stored XSS.

**Verdict:** **High risk.** The message field is safe, but the name field can be bypassed easily.

---

## `high.php`: Regex-Based Filtering

This file uses a regular expression to filter the name field.

```php
<?php

if( isset( $_POST[ 'btnSign' ] ) ) {
	// Get input
	$message = trim( $_POST[ 'mtxMessage' ] );
	$name    = trim( $_POST[ 'txtName' ] );

	// Sanitize message input
	$message = strip_tags( addslashes( $message ) ); // Strips HTML tags, then adds backslashes
	$message = ((isset($GLOBALS["___mysqli_ston"]) && is_object($GLOBALS["___mysqli_ston"])) ? mysqli_real_escape_string($GLOBALS["___mysqli_ston"], $message ) : ...); // SQL escaping
	$message = htmlspecialchars( $message ); // Encodes HTML. The message field is protected.

	// Sanitize name input
	$name = preg_replace( '/<(.*)s(.*)c(.*)r(.*)i(.*)p(.*)t/i', '', $name ); // Regex blacklist: removes text matching "<" followed by s, c, r, i, p, t in order
	$name = ((isset($GLOBALS["___mysqli_ston"]) && is_object($GLOBALS["___mysqli_ston"])) ? mysqli_real_escape_string($GLOBALS["___mysqli_ston"], $name ) : ...); // SQL escaping

	// Update database
	$query  = "INSERT INTO guestbook ( comment, name ) VALUES ( '$message', '$name' );";
	$result = mysqli_query($GLOBALS["___mysqli_ston"], $query ) or die( '<pre>' . ... . '</pre>' );
}
?>
```

**How the regex works:** `/<(.*)s(.*)c(.*)r(.*)i(.*)p(.*)t/i` matches a `<`, followed by the letters `s`, `c`, `r`, `i`, `p`, `t` in that order, with any characters between them. The `i` flag makes the match case-insensitive. This is an improvement over the `str_replace` approach in `medium.php`, but it is still a blacklist.

**Bypasses:**

```html
<!-- The regex requires s, c, r, i, p, t in order after "<". This payload has no "p" or "t" after the "<", so it does not match. -->
<img src=x onerror=alert(1)>

<!-- No "p" -->
<svg onload=alert(1)>

<!-- No "p" -->
<body onload=alert(document.cookie)>

<!-- Tag-splitting can also get past some patterns -->
<scr<script>ipt>alert(1)</script>
```

Tracing `<img src=x onerror=alert(1)>` through the regex: the `<` matches, and `s`, `c`, and `r` can be found in `src`. After that, the regex needs `i`, `p`, and `t` in order, and none of those letters appear after `src` in the payload. The pattern does not match, and the payload is stored unchanged.

The message field remains safe because of `htmlspecialchars`. The name field is still vulnerable.

**Verdict:** **High risk.** The regex is more thorough than the earlier approach, but blacklisting cannot cover every HTML tag, attribute, and event handler. The name field remains exploitable.

---

## `impossible.php`: Output Encoding, Prepared Statements, and CSRF Protection

This file applies the recommended controls.

```php
<?php

if( isset( $_POST[ 'btnSign' ] ) ) {
	// Check Anti-CSRF token
	checkToken( $_REQUEST[ 'user_token' ], $_SESSION[ 'session_token' ], 'index.php' ); // Verifies that the form token matches the session token

	// Get input
	$message = trim( $_POST[ 'mtxMessage' ] ); // Trims the message
	$name    = trim( $_POST[ 'txtName' ] ); // Trims the name

	// Sanitize message input
	$message = stripslashes( $message ); // Removes backslashes
	$message = ((isset($GLOBALS["___mysqli_ston"]) && is_object($GLOBALS["___mysqli_ston"])) ? mysqli_real_escape_string($GLOBALS["___mysqli_ston"], $message ) : ...); // SQL escaping (defense in depth)
	$message = htmlspecialchars( $message ); // Encodes HTML entities. This blocks XSS.

	// Sanitize name input
	$name = stripslashes( $name ); // Removes backslashes
	$name = ((isset($GLOBALS["___mysqli_ston"]) && is_object($GLOBALS["___mysqli_ston"])) ? mysqli_real_escape_string($GLOBALS["___mysqli_ston"], $name ) : ...); // SQL escaping
	$name = htmlspecialchars( $name ); // Encodes HTML entities. This blocks XSS.

	// Update database
	$data = $db->prepare( 'INSERT INTO guestbook ( comment, name ) VALUES ( :message, :name );' ); // PDO prepared statement with placeholders, not string concatenation
	$data->bindParam( ':message', $message, PDO::PARAM_STR ); // Binds the message as a string
	$data->bindParam( ':name', $name, PDO::PARAM_STR ); // Binds the name as a string
	$data->execute(); // Executes the prepared statement
}

// Generate Anti-CSRF token
generateSessionToken(); // Creates a new token for the next form render

?>
```

| Control | Function | Benefit |
| :--- | :--- | :--- |
| `checkToken()` | Validates the CSRF token | Blocks forged requests from other sites |
| `htmlspecialchars()` on **both** fields | Encodes `<`, `>`, `&`, `"`, and `'` | `<script>` is stored as `&lt;script&gt;` and displayed as text, not executed |
| PDO prepared statements with `bindParam` | Sends the SQL and the data separately | Placeholders are never parsed as SQL, so SQL injection is prevented |
| `generateSessionToken()` | Generates a new token on each render | Token rotation reduces replay risk |

This implementation uses output encoding rather than blacklisting. Instead of attempting to identify every dangerous tag, it encodes all special characters so that user input cannot be interpreted as HTML.

The `mysqli_real_escape_string` call is redundant, since prepared statements already prevent SQL injection. It provides defense in depth and does no harm.

**Verdict:** **Secure.** This is the pattern to follow: encode output, parameterize all queries, validate CSRF tokens, and never rely on blacklists.

---

## Summary

| File | Message field | Name field | SQL injection | CSRF | Overall |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `low.php` | Stored XSS | Stored XSS | Escaped, but SQL errors are exposed | None | Critical |
| `medium.php` | Safe (`htmlspecialchars`) | XSS (blacklist bypass) | Escaped | None | High risk |
| `high.php` | Safe | XSS (regex bypass) | Escaped | None | High risk |
| `impossible.php` | Safe | Safe | Prevented by PDO prepared statements | Token check | Secure |

---

## Key Takeaway

Blacklisting does not provide reliable protection against XSS. Each vulnerable file attempts to identify malicious input and block it, but attackers can always find tags, event handlers, encodings, or obfuscation techniques the filter does not anticipate.

`impossible.php` addresses this in two ways. It encodes all output with `htmlspecialchars()`, and it separates SQL code from data using PDO prepared statements. Treat user input as untrusted until it has been encoded for the context in which it is used.
