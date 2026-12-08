# 🚩 DVWA Reflected XSS: A Cynical Gen-Z Code Review

Reflected XSS (Cross-Site Scripting) is basically when a website takes
whatever you put in the URL and immediately spits it back onto the page
without checking if it's sus. If you put JavaScript in the URL, the
browser just runs it. GG, you just got pwned.

Here is the progression from "zero effort" to "actually secure" (Low to
Impossible levels).

## 🟢 Level 1: Low (Literally Zero Effort)

### 🧠 What is this code even doing?

This script checks the URL for a parameter called `name` (like
`page.php?name=Bestie`). If it finds one, it grabs that text and slaps
it right onto the webpage inside `<pre>` tags so it says "Hello Bestie".

### 🔍 Line-by-Line Breakdown

``` php
<?php // Tells the server: "Yo, wake up, we're writing PHP code now."

header ("X-XSS-Protection: 0"); // Explicitly tells the browser's built-in XSS filter to take a nap. Wild behavior.

// Is there any input?
if( array_key_exists( "name", $_GET ) && $_GET[ 'name' ] != NULL ) { // Checks if "?name=" exists in the URL AND isn't completely empty.
    // Feedback for end user
    $html .= '<pre>Hello ' . $_GET[ 'name' ] . '</pre>'; // Takes whatever is in the URL and glues it straight into the HTML page.
} // Closes the "if" check.

?> // Tells the server: "PHP is over, go back to normal HTML."
```

### 💀 The Vibe Check (Security Flaws)

-   **Trust Issues? Never Heard of Her:** The dev literally took
    `$_GET['name']`---which the user 100% controls---and concatenated it
    straight into `$html`. There is zero sanitization, zero validation,
    and zero survival instincts here.
-   **Disabling Seatbelts:** `X-XSS-Protection: 0` is there just to make
    sure older browsers don't accidentally save the developer from their
    own bad choices.
-   **How it gets cooked:**  Input goes straight into the HTML script with zero sanitization, so the browser just executes it on sight. Since the code just drops our input inside
    `<pre>Hello [HERE]</pre>`, we can just close the vibe with a script
    tag:
    -   **Payload:** `?name=<script>alert('bruh')</script>`
    -   **Result:** The browser sees
        `<pre>Hello <script>alert('bruh')</script></pre>` and executes
        the JS immediately. Light work.

## 🟡 Level 2: Medium (The "I Fixed It" Illusion)

### 🧠 What is this code even doing?

The dev realized people were injecting `<script>` tags and panicked.
Instead of actually learning how HTML encoding works, they used
`str_replace()` to delete the exact string `<script>` from the user's
input before putting it on the page.

### 🔍 Line-by-Line Breakdown

``` php
<?php // Starts the PHP block.

header ("X-XSS-Protection: 0"); // Still turning off browser protections. Commitment to the bit, I guess.

// Is there any input?
if( array_key_exists( "name", $_GET ) && $_GET[ 'name' ] != NULL ) { // Checks if "?name=" is in the URL and not empty.
    // Get input
    $name = str_replace( '<script>', '', $_GET[ 'name' ] ); // Searches for the exact lowercase word "<script>" and replaces it with nothing.

    // Feedback for end user
    $html .= "<pre>Hello {$name}</pre>"; // Puts the "cleaned" name variable into the HTML.
} // Closes the "if" block.

?> // Ends PHP.
```

### 💀 The Vibe Check (Security Flaws)

-   **Blacklist Fail:** Blacklisting bad words is the ultimate rookie
    mistake. `str_replace()` is **case-sensitive** and **non-recursive**
    (it only scans the string once).
-   **How it gets cooked (3 different ways because it's that fragile):**
    1.  **Just Yell It (Case Sensitivity):** `str_replace` only looks
        for lowercase `<script>`. Hit it with caps:
        -   **Payload:** `?name=<SCRIPT>alert('ligma')</SCRIPT>`
    2.  **The Nested Russian Doll (Non-recursive):** Since it only
        deletes `<script>` *once*, hide one inside another. When the
        middle gets deleted, the outer edges smash together to form
        `<script>`.
        -   **Payload:**
            `?name=<scr<script>ipt>alert('ez')</scr</script>ipt>`
    3.  **Forget `<script>` Entirely (Event Handlers):** HTML has like a
        hundred ways to run JS without `<script>`. Just break an image
        tag and use `onerror`:
        -   **Payload:** `?name=<img src=x onerror=alert('ratio')>`

## 🟠 Level 3: High (Regex Overconfidence)

### 🧠 What is this code even doing?

The dev got roasted for the Medium level bypasses and decided to pull
out Regular Expressions (Regex). They wrote a pattern to delete
`<script>` *and* any sneaky variations with weird capitalization or
random letters in between.

### 🔍 Line-by-Line Breakdown

``` php
<?php // Starts PHP.

header ("X-XSS-Protection: 0"); // Still allergic to browser security headers.

// Is there any input?
if( array_key_exists( "name", $_GET ) && $_GET[ 'name' ] != NULL ) { // Checks if "?name=" exists and has a value.
    // Get input
    $name = preg_replace( '/<(.*)s(.*)c(.*)r(.*)i(.*)p(.*)t/i', '', $_GET[ 'name' ] ); // Uses Regex to nuke anything starting with "<" followed by s-c-r-i-p-t (case-insensitive because of the "/i").

    // Feedback for end user
    $html .= "<pre>Hello {$name}</pre>"; // Prints the surviving text inside <pre> tags.
} // Ends the "if" check.

?> // Ends PHP.
```

### 💀 The Vibe Check (Security Flaws)

-   **Tunnel Vision:** The dev got so obsessed with blocking the word
    `script` (and nested tags, and uppercase tags) that they completely
    forgot JavaScript doesn't need the `<script>` tag to run.
-   **Ruining Normal UX:** Fun fact---because of all those `(.*)`
    wildcards, if someone's actual name has the letters
    `s, c, r, i, p, t` in that order after a `<` sign, this regex
    deletes their whole name. Broken *and* insecure. Iconic.
-   **How it gets cooked:** The **preg_replace** function uses **/** as delimiter trailing **i** after **slash (/)** as case-insensitive and .* represents no matter how many times gets those letters repeated gets replaced with empty string '' from _$GET['name']. Don't even use the word "script". Use an
    HTML tag with an event handler like `<img>`, `<svg>`, or `<body>`.
    -   **Payload:** `?name=<svg/onload=alert('no_script_needed')>`
    -   **Result:** The regex checks for s-c-r-i-p-t, doesn't find it,
        shrugs, and lets the `<svg>` tag execute JS on load.

## 🟣 Level 4: Impossible (Actually Cooked... In a Good Way)

### 🧠 What is this code even doing?

Finally, an adult entered the room. This code stops trying to "delete
bad words" and instead translates special HTML characters into harmless
text entities. It also adds an Anti-CSRF token so attackers can't force
a logged-in user to submit this form unknowingly.

### 🔍 Line-by-Line Breakdown

``` php
<?php // Starts PHP.

// Notice "X-XSS-Protection: 0" is finally GONE. Nature is healing.

// Is there any input?
if( array_key_exists( "name", $_GET ) && $_GET[ 'name' ] != NULL ) { // Checks if "?name=" is in the URL and not empty.
    // Check Anti-CSRF token
    checkToken( $_REQUEST[ 'user_token' ], $_SESSION[ 'session_token' ], 'index.php' ); // Verifies the request actually came from this site's form, not a sketchy third-party link.

    // Get input
    $name = htmlspecialchars( $_GET[ 'name' ] ); // THE GOAT. Converts characters like < and > into &lt; and &gt; so the browser treats them as plain text, not code.

    // Feedback for end user
    $html .= "<pre>Hello {$name}</pre>"; // Safely prints the escaped text.
} // Closes the "if" check.

// Generate Anti-CSRF token
generateSessionToken(); // Creates a fresh random token for the next request.

?> // Ends PHP.
```

### ✨ Why This Actually Slaps (The Fix)

-   **Context-Aware Output Encoding:** `htmlspecialchars()` is the gold
    standard here. If you try to send `<script>alert(1)</script>`, PHP
    turns it into `&lt;script&gt;alert(1)&lt;/script&gt;`. The browser
    literally prints the `<script>` tags on the screen as readable text
    instead of executing them. Zero chance of HTML injection inside
    `<pre>` tags.
-   **Defense in Depth:** Adding `checkToken()` ensures someone can't
    craft a malicious link and trick you into clicking it (CSRF), even
    if there were a bug here.

### 💡 TL;DR Rule for Your Own Code

Never try to outsmart hackers by filtering out "bad words"
(`str_replace`, `preg_replace`). You will lose. Always use **output
encoding** (`htmlspecialchars()` in PHP) right before rendering user
data in HTML.
