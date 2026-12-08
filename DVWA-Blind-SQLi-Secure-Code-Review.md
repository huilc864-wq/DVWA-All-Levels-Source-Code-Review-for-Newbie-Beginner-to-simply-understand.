# DVWA Blind SQL Injection — Secure Code Review

A walk-through of DVWA's four `SQL Injection (Blind)` source files — `low.php`, `medium.php`, `high.php`, `impossible.php` — for anyone reading PHP without a CS background. Each file below has the full code with a plain-language comment on every line, followed by: why it's broken, the exact payload that breaks it, why that payload works, and how the fix actually closes the hole. No prior security background assumed — a couple of terms are explained the first time they come up.

---

## low.php

```php
<?php                                                   // PHP code starts here
// ===== low.php : weakest security =====
// First, learn a few words:
// Database      = where information is stored (here, the list of users)
// Query         = a question sent to the database
// Input         = what the user types or sends
// SQL Injection = putting query commands inside the input so the question itself changes
// Blind         = the data is not shown directly; you only get a "exists / does not exist" answer
// Flow: take input → build query → send to database → show "exists" or "missing"

if( isset( $_GET[ 'Submit' ] ) ) {                      // Do the work only if Submit was pressed
	// Get input                                        // Section that takes the user's input
	$id = $_GET[ 'id' ];                                // RISK: takes id directly from the URL, with no check
	$exists = false;                                    // Assume at first the user does not exist

	switch ($_DVWA['SQLI_DB']) {                        // Pick the path based on which database is used
		case MYSQL:                                     // This part runs for MySQL
			// Check database                           // Section that searches the database
			$query  = "SELECT first_name, last_name FROM users WHERE user_id = '$id';";   // MAIN FLAW: input is joined directly into the query
			// Normal input : 1                         → user_id = '1'
			// Attack (true) : 1' AND '1'='1            → answer "exists"
			// Attack (false): 1' AND '1'='2            → answer "missing"
			// The attacker compares these two answers and extracts hidden data one step at a time
			try {                                       // Try this; if there is a problem, catch handles it
				$result = mysqli_query($GLOBALS["___mysqli_ston"],  $query ); // Removed 'or die' to suppress mysql errors | Runs the query; hiding errors does not fix the flaw
			} catch (Exception $e) {                    // If running the query fails
				print "There was an error.";            // GOOD: plain message, no internal details shown
				exit;                                   // Stop the script here
			}                                           // End of try-catch

			$exists = false;                            // Set to "missing" again (extra line)
			if ($result !== false) {                    // If the query ran correctly
				try {                                   // Try to read the result
					$exists = (mysqli_num_rows( $result ) > 0);   // At least one row found means "exists"
				} catch(Exception $e) {                 // If reading fails
					$exists = false;                    // Treat as "missing"
				}                                       // End of try-catch
			}                                           // End of if
			((is_null($___mysqli_res = mysqli_close($GLOBALS["___mysqli_ston"]))) ? false : $___mysqli_res);   // Close the database connection
			break;                                      // MySQL part done, leave the switch
		case SQLITE:                                    // This part runs for SQLite
			global $sqlite_db_connection;               // Use the connection created outside

			$query  = "SELECT first_name, last_name FROM users WHERE user_id = '$id';";   // Same flaw: input goes directly into the query
			try {                                       // Start trying
				$results = $sqlite_db_connection->query($query);   // Run the query
				$row = $results->fetchArray();          // Read the first row; a broken query can crash here
				$exists = $row !== false;               // A row found means "exists"
			} catch(Exception $e) {                     // If a problem is caught
				$exists = false;                        // Treat as "missing"
			}                                           // End of try-catch

			break;                                      // SQLite part done
	}                                                   // End of switch

	if ($exists) {                                      // If the user was found
		// Feedback for end user                        // Answer to the user
		$html .= '<pre>User ID exists in the database.</pre>';   // Add the "exists" message to the page
	} else {                                            // If not found
		// User wasn't found, so the page wasn't!       // User not found, so send 404
		header( $_SERVER[ 'SERVER_PROTOCOL' ] . ' 404 Not Found' );   // A different status code gives the attacker another clue

		// Feedback for end user                        // Answer to the user
		$html .= '<pre>User ID is MISSING from the database.</pre>';   // Add the "missing" message to the page
	}                                                   // End of if-else

}                                                       // End of the Submit section

// FIX: never join input into a query. Use a Prepared Statement:
// $stmt = $db->prepare('SELECT first_name, last_name FROM users WHERE user_id = :id');
// $stmt->bindValue(':id', (int)$id, PDO::PARAM_INT);   // Input is passed only as a value, never as a command
// $stmt->execute();

// PHP code ends here
?>
```

**Why it's vulnerable:** Line 20 builds the query by gluing `$id` straight into a string, inside single quotes: `WHERE user_id = '$id'`. PHP doesn't know the difference between "data" and "command" here — whatever text sits between those quotes becomes part of the SQL sentence the database reads. So if you can control the text, you can control the sentence.

**The payload:** `1' AND '1'='1` in the id field.

**Why that payload works:** Watch what the final query turns into once your input is pasted in:
```
SELECT first_name, last_name FROM users WHERE user_id = '1' AND '1'='1';
```
Your `'` closed the first quote early, so the database now reads `AND '1'='1'` as a second condition, not as part of the id. `'1'='1'` is always true, so the row for user 1 matches, and you get "exists". Flip it to `1' AND '1'='2`, and `'1'='2'` is always false — the row stops matching even if user 1 is real, and you get "missing". Nothing here reveals any actual data; you only ever see one of two words. But that's enough: you can now ask the database true/false questions one at a time (does the admin's name start with "a"? does it start with "b"? and so on) and rebuild the real data letter by letter from thousands of these yes/no answers. That's what "blind" means — you're blind to the data itself, but not to the answer of your yes/no question.

**The fix, in plain terms:** A prepared statement (shown in the comment under the code) sends the query shape and your input as two separate things. The database locks in "find a row where user_id equals (whatever the slot holds)" before it ever sees your input, so your input is only ever treated as a value — it can never add new conditions like `AND '1'='1'`, no matter what characters it contains.

---

## medium.php

```php
<?php                                                   // PHP code starts
// ===== medium.php : some protection, but in the wrong place =====
// What changed: input now comes by POST, and special characters are escaped
// Escape = putting \ before characters like quote (') so they are treated as plain text

if( isset( $_POST[ 'Submit' ]  ) ) {                    // Do the work if the form was submitted
	// Get input                                        // Section that takes the input
	$id = $_POST[ 'id' ];                               // RISK: POST looks hidden, but tools like Burp Suite can change it easily
	$exists = false;                                    // Start with "missing"

	switch ($_DVWA['SQLI_DB']) {                        // Pick the database
		case MYSQL:                                     // MySQL part
			$id = ((isset($GLOBALS["___mysqli_ston"]) && is_object($GLOBALS["___mysqli_ston"])) ? mysqli_real_escape_string($GLOBALS["___mysqli_ston"],  $id ) : ((trigger_error("[MySQLConverterToo] Fix the mysql_escape_string() call! This code does not work.", E_USER_ERROR)) ? "" : ""));   // If connected, escape the input; if not, raise an error

			// Check database                           // Search the database
			$query  = "SELECT first_name, last_name FROM users WHERE user_id = $id;";   // MAIN FLAW: there are no quotes around $id
			// Escaping only handles quote-like characters. This attack needs no quotes at all.
			// Attack (true) : 1 AND 1=1                → "exists"
			// Attack (false): 1 AND 1=2                → "missing"
			try {                                       // Start trying
				$result = mysqli_query($GLOBALS["___mysqli_ston"],  $query ); // Removed 'or die' to suppress mysql errors | Run the query
			} catch (Exception $e) {                    // If it fails
				print "There was an error.";            // Plain error message
				exit;                                   // Stop the script
			}                                           // End of try-catch

			$exists = false;                            // Set to "missing" again
			if ($result !== false) {                    // If the query worked
				try {                                   // Try to read the result
					$exists = (mysqli_num_rows( $result ) > 0); // The '@' character suppresses errors | A row found means "exists"; there is no @ on this line, so the old comment is misleading
				} catch(Exception $e) {                 // If it fails
					$exists = false;                    // "Missing"
				}                                       // End of try-catch
			}                                           // End of if
			
			break;                                      // MySQL part done
		case SQLITE:                                    // SQLite part
			global $sqlite_db_connection;               // Use the connection created outside
			
			$query  = "SELECT first_name, last_name FROM users WHERE user_id = $id;";   // Even weaker: no escaping and no quotes
			try {                                       // Start trying
				$results = $sqlite_db_connection->query($query);   // Run the query
				$row = $results->fetchArray();          // Read the first row
				$exists = $row !== false;               // A row found means "exists"
			} catch(Exception $e) {                     // If it fails
				$exists = false;                        // "Missing"
			}                                           // End of try-catch
			break;                                      // SQLite part done
	}                                                   // End of switch

	if ($exists) {                                      // If the user exists
		// Feedback for end user                        // Answer to the user
		$html .= '<pre>User ID exists in the database.</pre>';   // "Exists" message
	} else {                                            // If not
		// Feedback for end user                        // Answer to the user
		$html .= '<pre>User ID is MISSING from the database.</pre>';   // No 404 here, but the text alone still reveals the answer
	}                                                   // End of if-else
}                                                       // End of the Submit section

// FIX: do not rely on escaping. Use a Prepared Statement.
// Also check that the input contains digits only:
// if (!is_string($id) || !ctype_digit($id)) { exit('Invalid ID'); }
// Put this check right after taking the input, before the escaping line.

// PHP code ends
?>
```

**Why it's vulnerable:** This one tries to defend itself with `mysqli_real_escape_string()`, which puts a backslash in front of risky characters like `'` so they can't break out of a quoted string. The problem is line 95 doesn't use quotes at all: `WHERE user_id = $id` — no `'` around `$id` anywhere. Escaping a quote character is pointless when there was never a quote there to escape.

**The payload:** `1 OR 1=1` in the id field.

**Why that payload works:** The final query becomes:
```
SELECT first_name, last_name FROM users WHERE user_id = 1 OR 1=1;
```
No quote characters were needed to pull this off, so the escaping function never even got a chance to do anything. `1=1` is always true, `OR` means "either side being true is enough," so this now matches every row in the table and comes back "exists" regardless of what id you actually typed. This is the core lesson of this level: escaping protects you from one specific kind of character, but SQL Injection doesn't require those characters when there's no quoting around the value in the first place.

**The fix, in plain terms:** Same answer as before — a prepared statement, plus actually checking that the id is a number before it goes anywhere near a query (shown in the comment under the code).

---

## high.php

```php
<?php                                                   // PHP code starts
// ===== high.php : looks harder, but the flaw is still there =====
// What changed: input comes from a Cookie, plus LIMIT 1 and a random delay
// Cookie = a small piece of data kept in the browser. The user can edit it.

if( isset( $_COOKIE[ 'id' ] ) ) {                       // Run whenever a cookie named id exists
	// Get input                                        // Take the input
	$id = $_COOKIE[ 'id' ];                             // RISK: the cookie is trusted without any check
	$exists = false;                                    // Start with "missing"

	switch ($_DVWA['SQLI_DB']) {                        // Pick the database
		case MYSQL:                                     // MySQL part
			// Check database                           // Search the database
			$query  = "SELECT first_name, last_name FROM users WHERE user_id = '$id' LIMIT 1;";   // MAIN FLAW: input goes directly into the query again
			// LIMIT 1 = return at most one row. This is not a security control.
			// Attack: 1' AND 1=1#     → everything after # is ignored, including LIMIT 1
			try {                                       // Start trying
				$result = mysqli_query($GLOBALS["___mysqli_ston"],  $query ); // Removed 'or die' to suppress mysql errors | Run the query
			} catch (Exception $e) {                    // If it fails
				$result = false;                        // Mark as failed; no error is shown
			}                                           // End of try-catch

			$exists = false;                            // Set to "missing"
			if ($result !== false) {                    // If the query worked
				// Get results                          // Read the result
				try {                                   // Start trying
					$exists = (mysqli_num_rows( $result ) > 0); // The '@' character suppresses errors | A row found means "exists" (no @ on this line either)
				} catch(Exception $e) {                 // If it fails
					$exists = false;                    // "Missing"
				}                                       // End of try-catch
			}                                           // End of if

			((is_null($___mysqli_res = mysqli_close($GLOBALS["___mysqli_ston"]))) ? false : $___mysqli_res);   // Close the connection
			break;                                      // MySQL part done
		case SQLITE:                                    // SQLite part
			global $sqlite_db_connection;               // Use the connection created outside

			$query  = "SELECT first_name, last_name FROM users WHERE user_id = '$id' LIMIT 1;";   // Same flaw
			try {                                       // Start trying
				$results = $sqlite_db_connection->query($query);   // Run the query
				$row = $results->fetchArray();          // Read the first row
				$exists = $row !== false;               // A row found means "exists"
			} catch(Exception $e) {                     // If it fails
				$exists = false;                        // "Missing"
			}                                           // End of try-catch

			break;                                      // SQLite part done
	}                                                   // End of switch

	if ($exists) {                                      // If the user exists
		// Feedback for end user                        // Answer to the user
		$html .= '<pre>User ID exists in the database.</pre>';   // "Exists" message
	}                                                   // End of if
	else {                                              // If not
		// Might sleep a random amount                  // A random delay may happen
		if( rand( 0, 5 ) == 3 ) {                       // True about 1 time in 6
			sleep( rand( 2, 4 ) );                      // Wait 2 to 4 seconds
		}                                               // End of if
		// Purpose: make timing-based attacks (measuring response time) harder.
		// An attacker can use a longer delay, such as SLEEP(10), and still see the difference.
		// Attacks that read "exists / missing" are not stopped by this at all.

		// User wasn't found, so the page wasn't!       // User not found, so send 404
		header( $_SERVER[ 'SERVER_PROTOCOL' ] . ' 404 Not Found' );   // The status code also reveals the answer

		// Feedback for end user                        // Answer to the user
		$html .= '<pre>User ID is MISSING from the database.</pre>';   // "Missing" message
	}                                                   // End of else
}                                                       // End of the cookie section

// FIX: treat all input as untrusted, whether it comes from the URL, a form or a cookie.
// Use a Prepared Statement. Delays and LIMIT do not stop SQL Injection.

// PHP code ends
?>
```

**Why it's vulnerable:** The input source moved to a cookie, there's a `LIMIT 1` on the query, and there's a random sleep when nothing is found — none of which actually stop injection. Line 162 still glues `$id` straight into a quoted string, exactly like low.php. A cookie is not safer input than a URL parameter; it's just as easy to edit (browser dev tools, or any proxy tool, changes it in seconds), so "it's a cookie, not a GET parameter" buys nothing.

**The payload:** `1' AND 1=1#` as the cookie value (note the `#` at the end).

**Why that payload works:** The final query is:
```
SELECT first_name, last_name FROM users WHERE user_id = '1' AND 1=1#' LIMIT 1;
```
In MySQL, `#` starts a comment that runs to the end of the line, so everything after it — including the stray `'` and the `LIMIT 1` the developer added as a "safety net" — gets thrown away and never evaluated. You're left with a clean `AND 1=1`, always true, so you get "exists." The `LIMIT 1` turned out to be decoration, not a defense: it never stops you from injecting your own condition, it only limits how many rows a correct, unmodified query would have returned.

As for the random sleep: it only fires sometimes, and only on the "missing" branch, with a short, random duration. It's meant to stop an attacker from using response time itself as the signal (sending `... OR SLEEP(5)` and measuring whether the page took 5 seconds longer). But it doesn't block the "exists / missing" text difference used above at all, and a patient attacker can just send the same request several times and average out the random noise, or use a deliberately huge delay like `SLEEP(10)` that the small random sleep can't disguise.

**The fix, in plain terms:** Still the same core fix — a prepared statement. No amount of `LIMIT`, comments-stripping, or randomized delays substitutes for simply never letting user input become part of the SQL text.

---

## impossible.php

```php
<?php                                                   // PHP code starts
// ===== impossible.php : the safe way =====
// Flow: check token → check number → prepared statement → "exists" or "missing"

if( isset( $_GET[ 'Submit' ] ) ) {                      // Do the work if Submit was pressed
	// Check Anti-CSRF token                            // CSRF = another site sending a request in your name without your knowledge
	checkToken( $_REQUEST[ 'user_token' ], $_SESSION[ 'session_token' ], 'index.php' );   // GOOD: the request is rejected if the secret token does not match
	$exists = false;                                    // Start with "missing"

	// Get input                                        // Take the input
	$id = $_GET[ 'id' ];                                // Still untrusted; it is checked below

	// Was a number entered?                            // Was a number given?
	if(is_numeric( $id )) {                             // GOOD: no query runs for non-numbers (though 1.5 or 1e3 also pass)
		$id = intval ($id);                             // GOOD: convert to a whole number
		switch ($_DVWA['SQLI_DB']) {                    // Pick the database
			case MYSQL:                                 // MySQL part
				// Check the database                   // Search the database
				$data = $db->prepare( 'SELECT first_name, last_name FROM users WHERE user_id = (:id) LIMIT 1;' );   // KEY PROTECTION: the query shape is fixed first; :id is an empty slot
				$data->bindParam( ':id', $id, PDO::PARAM_INT );   // Fill the slot with a number; it can never become a command
				$data->execute();                       // Run the query safely

				$exists = $data->rowCount();            // Row count: 0 = missing, 1 = exists (not reliable for SELECT on every database)
				break;                                  // MySQL part done
			case SQLITE:                                // SQLite part
				global $sqlite_db_connection;           // Use the connection created outside

				$stmt = $sqlite_db_connection->prepare('SELECT COUNT(first_name) AS numrows FROM users WHERE user_id = :id LIMIT 1;' );   // Safe query shape; counts matching rows
				$stmt->bindValue(':id',$id,SQLITE3_INTEGER);   // Bind the value as a number
				$result = $stmt->execute();             // Run the query
				$result->finalize();                    // ORDER MISTAKE: the result is closed before it is read; this should come after reading
				if ($result !== false) {                // This check should come before finalize
					// There is no way to get the number of rows returned          // Rows cannot be counted directly
					// This checks the number of columns (not rows) just           // So the column count is checked
					// as a precaution, but it won't stop someone dumping          // This is only an extra precaution
					// multiple rows and viewing them one at a time.               // The real protection is the prepared statement

					$num_columns = $result->numColumns();   // How many columns came back
					if ($num_columns == 1) {            // One column is expected
						$row = $result->fetchArray();   // Read the row

						$numrows = $row[ 'numrows' ];   // Get the count
						$exists = ($numrows == 1);      // Exactly 1 means "exists"
					}                                   // End of column check
				}                                       // End of result check
				break;                                  // SQLite part done
		}                                               // End of switch

	}                                                   // End of number check

	// Get results                                      // Show the result
	if ($exists) {                                      // If the user exists
		// Feedback for end user                        // Answer to the user
		$html .= '<pre>User ID exists in the database.</pre>';   // "Exists" message
	} else {                                            // If not
		// User wasn't found, so the page wasn't!       // User not found, so send 404
		header( $_SERVER[ 'SERVER_PROTOCOL' ] . ' 404 Not Found' );   // Send 404 status

		// Feedback for end user                        // Answer to the user
		$html .= '<pre>User ID is MISSING from the database.</pre>';   // "Missing" message
	}                                                   // End of if-else
}                                                       // End of the Submit section

// Generate Anti-CSRF token                             // Section that creates a new token
generateSessionToken();                                 // A fresh secret token for the next request

// STILL WORTH NOTING: SQL Injection is blocked, but trying 1, 2, 3 still shows which IDs exist.
// On a real site, add login, permission checks and rate limiting (a cap on repeated attempts).

// PHP code ends
?>
```

**Why this one holds up:** Lines 245–246 are the whole story — `prepare()` sends the database the query's shape with an empty slot (`:id`) in it, and the database compiles and locks that shape in *before* any value is attached. Only afterward does `bindParam()` hand over your actual input, and it's handed over as pure data for that slot, with `PDO::PARAM_INT` telling the database to treat it strictly as an integer. There is no step where your input gets pasted into a string of SQL text, so there's no step where a quote, a `#`, an `OR`, or anything else you type could change what the query means. That's the real difference from every version above — not "more filtering," but a different mechanism that makes injection structurally impossible for this value.

**Is there a payload that breaks it?** No — not through the `id` parameter, which is the point of this exercise. The earlier `is_numeric()` check is a nice-to-have, not the reason this is safe; even without it, `PDO::PARAM_INT` would still stop injected SQL from being interpreted as SQL.

**What's still worth knowing:** This code blocks SQL Injection, but it's not a complete access-control story — anyone who can reach this page can still enumerate which user IDs exist by trying 1, 2, 3, 4... one at a time (just without being able to inject). A fix for *that* problem is authentication and permission checks (so only people who should be able to look up users can reach this page at all) plus rate limiting (so even an authorized user can't hammer it thousands of times a minute). That's a separate concern from SQL Injection, which is why it's noted separately rather than folded into "the fix."

---

## Takeaway

Every broken version above fails for the same root reason: user input gets pasted into the text of a SQL query, so the user ends up partly writing the query. Escaping characters, hiding error messages, adding `LIMIT`, or sleeping randomly all treat symptoms, not the cause. A prepared statement is the one fix that removes the cause — it separates "the query's shape" from "the value going into it" at the database level, so no input, however crafted, can turn into a new SQL command.
