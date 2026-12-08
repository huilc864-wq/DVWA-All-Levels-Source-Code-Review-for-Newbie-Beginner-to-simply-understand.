# Secure Code Review: DVWA OS Command Injection (`exec`) Module

When a web application runs OS commands through functions such as `shell_exec()`, passing raw or weakly filtered user input into the command string creates a serious trust-boundary vulnerability. This review examines how each version of the code handles that input.

---

## High: A Large Blacklist

### Overview

When the form submits an `ip` value, the code trims whitespace, removes a list of shell characters and operators, checks whether the server runs Windows or Linux/Unix, runs `ping`, and displays the output.

### Line-by-Line

```php
<?php // Starts PHP execution.

if( isset( $_POST[ 'Submit' ]  ) ) { // Checks if the Submit button was clicked.
    // Get input
    $target = trim($_REQUEST[ 'ip' ]); // Gets "ip" from the request and removes leading and trailing spaces.

    // Set blacklist
    $substitutions = array( // Builds a list of characters and strings the developer wants to delete.
        '||' => '', // Removes logical OR chaining.
        '&'  => '', // Removes ampersands.
        ';'  => '', // Removes semicolons.
        '| ' => '', // Removes a pipe followed by a space. Note that a plain "|" is not covered.
        '-'  => '', // Removes dashes.
        '$'  => '', // Removes dollar signs.
        '('  => '', // Removes opening parentheses.
        ')'  => '', // Removes closing parentheses.
        '`'  => '', // Removes backticks.
    ); // Ends the blacklist array.

    // Remove any of the characters in the array (blacklist).
    $target = str_replace( array_keys( $substitutions ), $substitutions, $target ); // Replaces each listed item with an empty string.

    // Determine OS and execute the ping command.
    if( stristr( php_uname( 's' ), 'Windows NT' ) ) { // Checks if the OS name contains "Windows NT".
        // Windows
        $cmd = shell_exec( 'ping  ' . $target ); // Appends $target to the Windows ping command.
    } // Ends the Windows branch.
    else { // Runs if the server is not Windows NT (for example, Linux).
        // *nix
        $cmd = shell_exec( 'ping  -c 4 ' . $target ); // Appends $target to the Unix-like ping command.
    } // Ends the *nix branch.

    // Feedback for the end user
    $html .= "<pre>{$cmd}</pre>"; // Displays the command output inside a <pre> element.
} // Ends the form-submission check.

?>
```

- **Payload:** `127.0.0.1|whoami`

- **Why it works:**

    - The blacklist maps `'| '` (a pipe followed by a space) to an empty string, but it does not cover a plain `'|'` with no space after it.
    - When `127.0.0.1|whoami` is submitted, `str_replace` leaves the `'|'` intact, and `trim()` does not affect characters in the middle of the string.
    - `shell_exec()` passes the string to the shell, which pipes into `whoami` and executes it.

### Why It Still Fails

Blacklists are fragile against shell interpreters because shells support many parsing and command-control features. Removing a few guessed characters does not guarantee the remaining input is safe. In this case, the code removes a pipe followed by a space (`| `) but does not remove every possible pipe character.

The core problem remains: user-controlled input is concatenated into a shell command.

---

## Impossible: Structured Validation

### Overview

This version checks an Anti-CSRF token, splits the input on dots, verifies that it contains four numeric parts, rebuilds the IP address from those parts, and then runs `ping`.

### Line-by-Line

```php
<?php // Starts PHP execution.

if( isset( $_POST[ 'Submit' ]  ) ) { // Checks if the form was submitted.
    // Check Anti-CSRF token
    checkToken( $_REQUEST[ 'user_token' ], $_SESSION[ 'session_token' ], 'index.php' ); // Checks that the request has a valid session token.

    // Get input
    $target = $_REQUEST[ 'ip' ]; // Reads the submitted "ip" value.
    $target = stripslashes( $target ); // Removes backslashes from the input.

    // Split the IP into 4 octets
    $octet = explode( ".", $target ); // Splits the input wherever a dot appears.

    // Check if each octet is numeric
    if( ( is_numeric( $octet[0] ) ) && ( is_numeric( $octet[1] ) ) && ( is_numeric( $octet[2] ) ) && ( is_numeric( $octet[3] ) ) && ( sizeof( $octet ) == 4 ) ) { // Checks that there are four parts and each is numeric.
        // If all 4 octets are numeric, put the IP back together.
        $target = $octet[0] . '.' . $octet[1] . '.' . $octet[2] . '.' . $octet[3]; // Reconstructs the IP from the checked parts.

        // Determine OS and execute the ping command.
        if( stristr( php_uname( 's' ), 'Windows NT' ) ) { // Checks if the host OS is Windows NT.
            // Windows
            $cmd = shell_exec( 'ping  ' . $target ); // Runs ping with the reconstructed IP.
        } // Ends the Windows branch.
        else { // Otherwise, treats the host as *nix.
            // *nix
            $cmd = shell_exec( 'ping  -c 4 ' . $target ); // Runs ping with four packets.
        } // Ends the *nix branch.

        // Feedback for the end user
        $html .= "<pre>{$cmd}</pre>"; // Displays the ping output.
    } // Ends the four-part validation block.
    else { // Runs if validation fails.
        // Inform the user that the input is invalid.
        $html .= '<pre>ERROR: You have entered an invalid IP.</pre>'; // Displays an error message.
    } // Ends the else block.
} // Ends the form-submission check.

// Generate Anti-CSRF token
generateSessionToken(); // Generates or refreshes the session token.

?>
```

- **Payload:** No working command injection payload (for example, `127.0.0.1;whoami` fails).

- **Why it works as a defense:**

    - `explode(".", $target)` splits the input on dots, and the `if` condition requires `sizeof($octet) == 4` and `is_numeric()` on all four octets.
    - Injecting `;whoami`, `|id`, or `$(...)` either adds extra elements or introduces non-numeric characters. Validation then fails and returns `ERROR: You have entered an invalid IP.`
    - Even with unusual input, `$target` is reconstructed strictly from `$octet[0]` through `$octet[3]`, joined by `.`. In addition, `checkToken()` blocks forged CSRF requests.

### Why This Is Stronger

Instead of trying to remove every potentially dangerous shell character, this code expects a specific input structure and rebuilds the value from the checked parts.

However, some validation weaknesses remain:

- `is_numeric()` is broader than "contains only decimal digits." It can accept numeric formats that are not valid IPv4 octets.
- The code does not check that each octet is between `0` and `255`.
- The size check should ideally happen before accessing `$octet[0]` through `$octet[3]`.
- A CSRF token protects against Cross-Site Request Forgery. It does **not** prevent OS command injection.

For real applications, use strict IP validation, such as PHP's `filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)`, and avoid passing user input through a shell.

---

## Low: No Protection

### Overview

There is no filtering or validation. Whatever arrives in `$_REQUEST['ip']` is appended directly to the command passed to `shell_exec()`.

### Line-by-Line

```php
<?php // Starts PHP execution.

if( isset( $_POST[ 'Submit' ]  ) ) { // Checks if the form was submitted.
    // Get input
    $target = $_REQUEST[ 'ip' ]; // Reads the raw "ip" input without validation.

    // Determine OS and execute the ping command.
    if( stristr( php_uname( 's' ), 'Windows NT' ) ) { // Checks if the OS is Windows NT.
        // Windows
        $cmd = shell_exec( 'ping  ' . $target ); // Concatenates raw user input into the Windows ping command.
    } // Ends the Windows branch.
    else { // Otherwise, assumes a Unix-like OS.
        // *nix
        $cmd = shell_exec( 'ping  -c 4 ' . $target ); // Concatenates raw user input into the Unix-like ping command.
    } // Ends the *nix branch.

    // Feedback for the end user
    $html .= "<pre>{$cmd}</pre>"; // Displays the command output.
} // Ends the form-submission check.

?>
```

- **Payload:** `127.0.0.1 && whoami` (Windows) or `127.0.0.1 ; id` (Linux/Unix)

- **Why it works:**

    - There is no filtering or validation on `$_REQUEST['ip']`.
    - `shell_exec()` concatenates the input directly into the `ping` command and hands the full string to the OS shell.
    - Shell control operators such as `&&` or `;` tell the shell to run a second command alongside or after `ping`.

### Why It Fails

There is no reliable boundary between the expected IP address and the rest of the shell command.

Because `shell_exec()` runs a command through a shell, untrusted input can change how that command is interpreted. This creates an OS command injection vulnerability.

---

## Medium: A Two-Item Blacklist

### Overview

Like the High version, this code reads `$_REQUEST['ip']` and appends it to a `shell_exec()` command. The difference is that it first attempts to remove two sequences: `&&` and `;`.

### Line-by-Line

```php
<?php // Starts PHP execution.

if( isset( $_POST[ 'Submit' ]  ) ) { // Checks if the form was submitted.
    // Get input
    $target = $_REQUEST[ 'ip' ]; // Reads the raw "ip" value from the request.

    // Set blacklist
    $substitutions = array( // Defines a blacklist containing two entries.
        '&&' => '', // Removes the logical AND operator sequence.
        ';'  => '', // Removes semicolons.
    ); // Ends the array.

    // Remove the listed strings from the input.
    $target = str_replace( array_keys( $substitutions ), $substitutions, $target ); // Replaces each listed sequence with an empty string.

    // Determine OS and execute the ping command.
    if( stristr( php_uname( 's' ), 'Windows NT' ) ) { // Checks if the OS is Windows NT.
        // Windows
        $cmd = shell_exec( 'ping  ' . $target ); // Runs ping with the filtered input appended.
    } // Ends the Windows branch.
    else { // Otherwise, assumes a Unix-like OS.
        // *nix
        $cmd = shell_exec( 'ping  -c 4 ' . $target ); // Runs ping with four packets.
    } // Ends the *nix branch.

    // Feedback for the end user
    $html .= "<pre>{$cmd}</pre>"; // Displays the command output inside a <pre> element.
} // Ends the form-submission check.

?>
```

- **Payload:** `127.0.0.1 | whoami` (or `127.0.0.1 || id`)

- **Why it works:**

    - This code only removes `'&&'` and `';'`.
    - Other command chaining and piping operators, such as `|` and `||`, are not in `$substitutions`. They pass through to `shell_exec()` and are interpreted by the shell.

### Why It Fails

Blocking two specific sequences does not make shell input safe. Shells have many parsing features, and a blacklist only blocks the exact strings listed in the array.

The fundamental vulnerability is unchanged: untrusted input is concatenated into a shell command.

---

## Recommended Fixes

1. **Avoid shell commands when possible.** Use native language libraries or APIs instead of starting a system shell.
2. **Use strict allowlist validation.** If the application expects an IPv4 address, validate that the entire input is a valid IPv4 address.
3. **Avoid command-string concatenation.** If an external executable is genuinely necessary, use an execution API that accepts an argument array and does not invoke a shell, where supported.
4. **Use least privilege.** The web application should run with only the operating-system permissions it actually needs.
5. **Keep output controlled.** Avoid exposing unnecessary system details or raw error output to users.

**Key takeaway:** Blacklists try to guess what an attacker might enter. Allowlist validation defines exactly what the application is willing to accept. Better still, avoid passing user-controlled data to a shell at all.
