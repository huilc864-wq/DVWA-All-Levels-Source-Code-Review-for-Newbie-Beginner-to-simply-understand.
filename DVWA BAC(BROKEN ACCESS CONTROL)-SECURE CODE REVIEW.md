# Broken Access Control Walkthrough 

Broken Access Control happens when a web app verifies *who* you are—or checks a convenient little clue—without truly enforcing *what you're allowed to touch*. Let’s look at each of these four snippets in the order you shared them.

---

## 1. Session Check Without Session Hardening (`high_3.php`)

### What this code is doing
First, it looks up the logged-in user’s ID and role from the database using a prepared statement. Then, if `action` and `user_id` are passed in the URL, it checks that `user_id` is digits only, confirms that target user exists in the database, compares the requested ID to `$_SESSION['user_id']`, renders the profile with `htmlspecialchars()`, and logs the attempt into a `bac_log` table (creating that table first if needed).

### Line-by-line notes
```php
<?php // Opens the PHP tag so the server knows to process this script.
if (!defined('DVWA_WEB_PAGE_TO_ROOT')) { // Checks if the root path constant hasn't been set yet.
    define('DVWA_WEB_PAGE_TO_ROOT', '../../../'); // Sets the relative path back to the app root.
} // Closes the constant check.

// Get current user's ID with prepared statement
$query = "SELECT user_id, role FROM users WHERE user = ? LIMIT 1"; // SQL template with a placeholder (?) for the username.
$stmt = mysqli_prepare($GLOBALS["___mysqli_ston"], $query); // Prepares the SQL query safely on the database connection.
$currentUser = dvwaCurrentUser(); // Grabs the currently authenticated username.
mysqli_stmt_bind_param($stmt, "s", $currentUser); // Binds $currentUser as a string ("s") into the placeholder.

mysqli_stmt_execute($stmt); // Runs the prepared statement against the database.
$result = mysqli_stmt_get_result($stmt); // Fetches the result set from the executed statement.
$user_info = ($result && mysqli_num_rows($result) > 0) ? mysqli_fetch_assoc($result) : ['user_id' => 0, 'role' => '']; // Pulls the row or falls back to defaults if none found.
$current_user_id = intval($user_info['user_id']); // Converts the current user's ID into a clean integer.
$role = $user_info['role']; // Stores the user's role string.
mysqli_stmt_close($stmt); // Closes the statement to free database resources.

// Better access control (but still vulnerable to session fixation)
$html = ""; // Starts an empty HTML string for building page output.
if (isset($_GET['action']) && isset($_GET['user_id'])) { // Checks that both "action" and "user_id" exist in the query string.
    if (!preg_match('/^\d+$/', $_GET['user_id'])) { // Ensures user_id contains only digits (0-9) from start to finish.
        $html .= "<p>Invalid user ID format. Please enter a number.</p>"; // Shows a friendly error if non-digits were sent.
    } else { // Proceeds once user_id looks like a pure number.
        $id = intval($_GET['user_id']); // Casts the requested user_id to an integer.

        // Check if user exists first using prepared statement
        $check_query = "SELECT user_id FROM users WHERE user_id = ? LIMIT 1"; // Query to sif ID exists
        $check_stmt = mysqli_prepare($GLOBALS["___mysqli_ston"], $check_query); // Prepares the existence check.
        mysqli_stmt_bind_param($check_stmt, "i", $id); // Binds $id as an integer ("i").
        mysqli_stmt_execute($check_stmt); // Executes the check.
        mysqli_stmt_store_result($check_stmt); // Buffers the result so we can count rows reliably.
        $user_exists = (mysqli_stmt_num_rows($check_stmt) > 0); // True if at least one matching user row exists.
        mysqli_stmt_close($check_stmt); // Closes the existence-check statement.

        if (!$user_exists) { // Runs if no user has that ID.
            $html .= "<p>No user found with ID: {$id}</p>"; // Tells the user that ID wasn't found.
        } else { // Runs when the target user exists.
            // "Secure" session-based check (but vulnerable to session fixation)
            if (isset($_SESSION['user_id'])) { // Checks whether user_id is stored in the server-side session.
                $session_id = intval($_SESSION['user_id']); // Reads the session's user_id as an integer.

                if ($id == $session_id) { // Compares requested ID against the session's user_id.
                    // Access granted - using prepared statement
                    $query = "SELECT first_name, last_name, user_id, avatar FROM users WHERE user_id = ?"; // Gets from ID.
                    $stmt = mysqli_prepare($GLOBALS["___mysqli_ston"], $query); // Prepares the profile query.
                    mysqli_stmt_bind_param($stmt, "i", $id); // Binds $id as an integer.
                    mysqli_stmt_execute($stmt); // Runs the profile query.
                    $result = mysqli_stmt_get_result($stmt); // Gets the query results.

                    if ($result && mysqli_num_rows($result) > 0) { // Checks that a profile row came back.
                        $row = mysqli_fetch_assoc($result); // Reads profile fields into an associative array.
                        $html .= "
                            <div class=\"profile-info\">
                                <h3>User Profile</h3>
                                <p>User ID: " . htmlspecialchars($row['user_id'], ENT_QUOTES, 'UTF-8') . "</p>
                                <p>Name: " . htmlspecialchars($row['first_name'], ENT_QUOTES, 'UTF-8') . " " .
                            htmlspecialchars($row['last_name'], ENT_QUOTES, 'UTF-8') . "</p>
                                <p>Avatar: " . htmlspecialchars($row['avatar'], ENT_QUOTES, 'UTF-8') . "</p>
                                <!-- Hint: Session management is better, but still vulnerable... -->
                            </div>"; // Encodes output fields safely into HTML so stored text can't break markup.
                    } // Ends result check.
                    mysqli_stmt_close($stmt); // Closes the profile statement.
                } else { // Runs if requested $id doesn't match $session_id.
                    $html .= "<p>Access denied. You can only view your own profile.</p>"; // Blocks viewing another user's profile.
                } // Ends ID comparison.
            } else { // Runs if $_SESSION['user_id'] isn't set yet.
                $html .= "<p>Access denied. No user_id in session.</p>"; // Denies access when session ID is missing.
            } // Ends session check.
        } // Ends user-exists branch.

        // Log access attempts with prepared statement
        try { // Wraps logging so database hiccups won't crash the whole page.
            // First check if the bac_log table exists
            $check_table = "SHOW TABLES LIKE 'bac_log'"; // Checks whether the audit table already exists.
            $table_exists = mysqli_query($GLOBALS["___mysqli_ston"], $check_table); // Runs the table check.

            if ($table_exists && mysqli_num_rows($table_exists) == 0) { // True when bac_log hasn't been created yet.
                // Create the table if it doesn't exist
                $create_table = "CREATE TABLE IF NOT EXISTS bac_log (
                    id INT(6) UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                    user_id INT(6) NULL,
                    target_id INT(6) NULL,
                    ip_address VARCHAR(50) NULL, //can be 50 char wide and null
                    action VARCHAR(50) NULL,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )"; // Defines columns for logging access attempts.
                mysqli_query($GLOBALS["___mysqli_ston"], $create_table); // Creates the log table.
            } // Ends table-creation check.

            // Log the access attempt with prepared statement
            $ip = isset($_SERVER['HTTP_X_FORWARDED_FOR']) ? $_SERVER['HTTP_X_FORWARDED_FOR'] : $_SERVER['REMOTE_ADDR']; // Grabs forwarded IP if present, else client IP.
            $target_id = $user_exists ? $id : 0; // Records 0 if the target user didn't exist.

            $log_query = "INSERT INTO bac_log (user_id, target_id, ip_address) VALUES (?, ?, ?)"; // Prepared insert for the log entry.
            $log_stmt = mysqli_prepare($GLOBALS["___mysqli_ston"], $log_query); // Prepares the log insert.
            mysqli_stmt_bind_param($log_stmt, "iis", $current_user_id, $target_id, $ip); // Binds current user ID, target ID, and IP string.
            mysqli_stmt_execute($log_stmt); // Saves the log record.
            mysqli_stmt_close($log_stmt); // Closes the log statement.
        } catch (Exception $e) { // Catches exceptions thrown inside the try block.
            // Silently fail if logging doesn't work
        } // Ends try/catch.
    } // Ends numeric validation else branch.
} // Ends GET parameter check.

// Set initial session if not exists
if (!isset($_SESSION['user_id'])) { // Checks if $_SESSION['user_id'] hasn't been initialized yet.
    $_SESSION['user_id'] = $current_user_id; // Stores the current user's ID in the session.
} // Ends session initialization.
?> // Closes PHP.
```

### Payload & Why It Works
* **Test / Attack Scenario:** Visiting `?action=view&user_id=2` while logged in as ID `1` is blocked, whereas a **session fixation** scenario—where an attacker forces or fixes a known session ID into a victim's session before authentication and session IDs aren't regenerated upon login—can tie the session to the wrong identity if session lifecycle isn't properly rotated.
* **Why it works / behaves this way:**
  * The SQL queries here are safely parameterized and profile fields use `htmlspecialchars()`, which stops SQL injection and HTML breaking inside those fields.
  * However, `$_SESSION['user_id']` is only set when `!isset($_SESSION['user_id'])` at the bottom of the script and session identifiers aren't regenerated on privilege/auth transitions, leaving session fixation risks when session state isn't cleanly managed.

### Why the weak spot matters
Checking `$id == $session_id` is a step in the right direction compared to trusting raw user input, dear. Still, access control isn't just one `if` statement—if session IDs aren't regenerated on login or session state gets fixed ahead of time, session integrity can be undermined.

---

## 2. Layered Validation, Rate Limiting & Logging (`impossible_3.php`)

### What this code is doing
This version turns on error display, validates `user_id` as digits, looks up the current user and role via prepared statements, checks if the target user exists, enforces a rate limit using `bac_log`, checks authorization (`$current_user_id === $id`), runs a prepared query with an access condition, encodes output with `htmlspecialchars()`, and records security/access events.

### Line-by-line notes
```php
<?php // Opens PHP processing.
if (!defined('DVWA_WEB_PAGE_TO_ROOT')) { // Checks whether the root path constant is defined.
    define('DVWA_WEB_PAGE_TO_ROOT', '../../../'); // Defines the relative root path.
} // Closes constant check.
error_reporting(E_ALL); // Enables reporting of all PHP notices, warnings, and errors.
ini_set('display_errors', 1); // Tells PHP to print errors directly to the output.

// Initialize variables
$html = ""; // Initializes the HTML output buffer.
$id = 0; // Initializes target user ID to 0.
$current_user_id = 0; // Initializes current user ID to 0.

// Most secure implementation with multiple layers of security
if (isset($_GET['action']) && isset($_GET['user_id'])) { // Runs only when both query parameters are supplied.
    // 1. Input Validation
    if (!preg_match('/^\d+$/', $_GET['user_id'])) { // Rejects anything that isn't strictly one or more digits.📝 // delemiter \d means digit + means repeatation. $ marks end
        $html .= "<p>Invalid user ID format. Please enter a number.</p>"; // Informs the user of bad input format.
    } else { // Continues with a digit-only user_id.
        $id = intval($_GET['user_id']); // Converts the digit string into an integer.

        // 2. Get Current User with Prepared Statement
        $query = "SELECT user_id, role FROM users WHERE user = ? LIMIT 1"; // Gets user's ID and role from user
        $stmt = mysqli_prepare($GLOBALS["___mysqli_ston"], $query); // Prepares the query.
        if ($stmt) { // Ensures statement preparation succeeded.
            $current_user = dvwaCurrentUser(); // Gets the current logged-in username.
            mysqli_stmt_bind_param($stmt, "s", $current_user); // Binds username string safely.
            mysqli_stmt_execute($stmt); // Executes the lookup.
            $result = mysqli_stmt_get_result($stmt); // Retrieves the result set.

            if ($result && mysqli_num_rows($result) > 0) { // Checks that the user record exists.
                $row = mysqli_fetch_assoc($result); // Reads user row into an array.
                $current_user_id = intval($row['user_id']); // Stores integer ID of the current user.
                $user_role = $row['role']; // Stores the current user's role.
                mysqli_stmt_close($stmt); // Closes the statement.
                
                // 3. Check if target user exists
                $user_exists = false; // Defaults existence flag to false.
                $check_query = "SELECT user_id FROM users WHERE user_id = ? LIMIT 1"; // Checks if ID exists.
                $check_stmt = mysqli_prepare($GLOBALS["___mysqli_ston"], $check_query); // Prepares existence query.
                if ($check_stmt) { // Checks statement preparation.
                    mysqli_stmt_bind_param($check_stmt, "i", $id); // Binds target $id as integer.
                    mysqli_stmt_execute($check_stmt); // Executes existence check.
                    mysqli_stmt_store_result($check_stmt); // Stores result to read row count.
                    $user_exists = (mysqli_stmt_num_rows($check_stmt) > 0); // Marks true if target user exists.
                    mysqli_stmt_close($check_stmt); // Closes statement.
                    
                    if (!$user_exists) { // Runs if target ID does not exist.
                        $html .= "<p>No user found with ID: {$id}</p>"; // Displays not-found message.
                        // Log the attempt to access non-existent user
                        logAccessAttempt($current_user_id, $id, 'non_existent_user_access'); // Records lookup of a missing user ID.
                    } else if (isRateLimitExceeded($current_user_id)) { // Checks if this user exceeded recent request limits.
                        // 4. Rate Limiting Check
                        $html .= "<p>Too many requests. Please try again later.</p>"; // Throttles excessive requests.
                    } else { // Proceeds to authorization when user exists and isn't rate-limited.
                        // 5. Access Control Check
                        $can_access = false; // Defaults access decision to denied.
                        if ($current_user_id === $id) { // Grants access only when viewing one's own profile.
                            $can_access = true; // Users can always view their own profile // Sets access flag to true for self-access.
                        } // Ends self-access check.
                        // elseif ($user_role === 'admin') { // Commented-out admin bypass branch.
                        //     $can_access = true; // Admins can view all profiles // Commented-out note for admin privilege.
                        // } // End of commented admin check.

                        if ($can_access) { // Proceeds only if access was granted.
                            try { // Catches unexpected runtime exceptions during profile retrieval.
                                // Secure Data Retrieval
                                $query = "SELECT first_name, last_name, user_id, avatar 
                                            FROM users 
                                            WHERE user_id = ? 
                                            AND (user_id = ? OR ? = 'admin')
                                            LIMIT 1"; // Enforces ownership or admin condition right in SQL.

                                $stmt = mysqli_prepare($GLOBALS["___mysqli_ston"], $query); // Prepares profile query.

                                if (!$stmt) { // Handles failed statement preparation.
                                    $html .= "<p>Database error: " . mysqli_error($GLOBALS["___mysqli_ston"]) . "</p>"; // Shows DB error detail.
                                } else { // Statement prepared cleanly.
                                    $bind_success = mysqli_stmt_bind_param($stmt, "iis", $id, $current_user_id, $user_role); // Binds target ID, current user ID, and role.

                                    if (!$bind_success) { // Checks if parameter binding succeeded.
                                        $html .= "<p>Database error: " . mysqli_stmt_error($stmt) . "</p>"; // Reports bind error.
                                    } else { // Binding succeeded.
                                        $execute_success = mysqli_stmt_execute($stmt); // Executes the profile query.

                                        if (!$execute_success) { // Checks if execution succeeded.
                                            $html .= "<p>Database error: " . mysqli_stmt_error($stmt) . "</p>"; // Reports execution error.
                                        } else { // Query executed cleanly.
                                            $result = mysqli_stmt_get_result($stmt); // Fetches result set.

                                            if (!$result) { // Checks if result set is valid.
                                                $html .= "<p>Database error: " . mysqli_error($GLOBALS["___mysqli_ston"]) . "</p>"; // Reports result error.
                                            } else if (mysqli_num_rows($result) > 0) { // Checks that a matching profile row was returned.
                                                $row = mysqli_fetch_assoc($result); // Reads profile row.

                                                // Output Encoding
                                                $html .= "
                                                <div class=\"profile-info\">
                                                  <h3>User Profile</h3>
                                                  <p>User ID: " . htmlspecialchars($row['user_id'], ENT_QUOTES, 'UTF-8') . "</p>
                                                  <p>Name: " . htmlspecialchars($row['first_name'], ENT_QUOTES, 'UTF-8') . " " .
                                                                htmlspecialchars($row['last_name'], ENT_QUOTES, 'UTF-8') . "</p>
                                                  <p>Avatar: " . htmlspecialchars($row['avatar'], ENT_QUOTES, 'UTF-8') . "</p>
                                                </div>"; // Encodes all rendered fields into safe HTML.

                                                // Log Successful Access
                                                logAccessAttempt($current_user_id, $id, 'view_profile_success'); // Logs authorized profile view.
                                            } else { // Runs if no authorized row matched.
                                                $html .= "<p>Access denied. Insufficient privileges.</p>"; // Denies access cleanly.
                                                logSecurityEvent('access_denied', $id, $current_user_id); // Logs denied attempt.
                                            } // Ends row check.
                                        } // Ends execute check.
                                    } // Ends bind check.
                                    mysqli_stmt_close($stmt); // Closes statement.
                                } // Ends prepared statement block.
                            } catch (Exception $e) { // Catches thrown exceptions.
                                $html .= "<p>An error occurred. Please try again later.</p>"; // Shows generic error to user.
                                logSecurityEvent('system_error', $id, $current_user_id, $e->getMessage()); // Logs exception details internally.
                            } // Ends try/catch.
                        } else { // Runs when $can_access is false.
                            $html .= "<p>Access denied. Insufficient privileges.</p>"; // Informs user access is denied.
                            logSecurityEvent('unauthorized_access', $id, $current_user_id); // Records unauthorized access attempt.

                            // Security Monitoring
                            checkForSuspiciousActivity($current_user_id, $id); // Checks if repeated unauthorized attempts crossed the threshold.
                        } // Ends $can_access branch.
                    } // Ends rate-limit branch.
                } else { // Runs if target-user check statement failed to prepare.
                    $html .= "<p>Database error: " . mysqli_error($GLOBALS["___mysqli_ston"]) . "</p>"; // Displays DB error.
                } // Ends $check_stmt branch.
            } else { // Runs if current user wasn't found in users table.
                $html .= "<p>Authentication error.</p>"; // Displays auth error.
                if (isset($stmt)) { // Checks if $stmt was set before closing.
                    mysqli_stmt_close($stmt); // Closes the statement.
                } // Ends close check.
            } // Ends current-user check.
        } else { // Runs if current-user statement failed to prepare.
            $html .= "<p>Database error: " . mysqli_error($GLOBALS["___mysqli_ston"]) . "</p>"; // Displays DB error.
        } // Ends $stmt branch.
    } // Ends digit validation branch.
} // Ends outer GET check.

// Helper Functions
function isRateLimitExceeded($user_id) // Checks if a user made 10+ logged actions in the last 300 seconds.
{
    $timeframe = 300; // 5 minutes // Window size in seconds.
    $max_attempts = 10; // Maximum allowed attempts within the timeframe.

    // First check if the bac_log table exists
    $check_table = "SHOW TABLES LIKE 'bac_log'"; // Query checking for bac_log table.
    $table_exists = mysqli_query($GLOBALS["___mysqli_ston"], $check_table); // Runs table check.
    
    if ($table_exists && mysqli_num_rows($table_exists) == 0) { // Creates bac_log if absent.
        // Create the table if it doesn't exist
        $create_table = "CREATE TABLE IF NOT EXISTS bac_log (
            id INT(6) UNSIGNED AUTO_INCREMENT PRIMARY KEY,
            user_id INT(6) NULL,
            target_id INT(6) NULL,
            ip_address VARCHAR(50) NULL,
            action VARCHAR(50) NULL,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )"; // Schema for bac_log.
        mysqli_query($GLOBALS["___mysqli_ston"], $create_table); // Executes table creation.
    } // Ends table creation check.

    $query = "SELECT COUNT(*) as attempt_count 
              FROM bac_log 
              WHERE user_id = ? 
              AND timestamp > DATE_SUB(NOW(), INTERVAL ? SECOND)"; // Counts recent rows for this user_id.

    $stmt = mysqli_prepare($GLOBALS["___mysqli_ston"], $query); // Prepares count query.
    if ($stmt) { // Checks statement preparation.
        mysqli_stmt_bind_param($stmt, "ii", $user_id, $timeframe); // Binds user_id and timeframe in seconds.
        mysqli_stmt_execute($stmt); // Executes count query.
        $result = mysqli_stmt_get_result($stmt); // Fetches count result.
        $row = mysqli_fetch_assoc($result); // Reads count row.
        mysqli_stmt_close($stmt); // Closes statement.
        return $row['attempt_count'] >= $max_attempts; // Returns true if threshold is reached or exceeded.
    } // Ends statement check.
    return false; // If there was an error, don't rate limit // Fails open on query error.
} // Ends isRateLimitExceeded.

function logAccessAttempt($user_id, $target_id, $action) // Logs an access event with user, target, IP, and action label.
{
    // Ensure target_id is a valid integer
    $target_id = intval($target_id); // Casts target_id to integer.
    
    // Get IP address
    $ip = isset($_SERVER['HTTP_X_FORWARDED_FOR']) ? $_SERVER['HTTP_X_FORWARDED_FOR'] : $_SERVER['REMOTE_ADDR']; // Reads client IP (respecting X-Forwarded-For if set).
    
    // First check if the bac_log table exists
    $check_table = "SHOW TABLES LIKE 'bac_log'"; // Checks for bac_log table.
    $table_exists = mysqli_query($GLOBALS["___mysqli_ston"], $check_table); // Runs table check.
    
    if ($table_exists && mysqli_num_rows($table_exists) == 0) { // Creates table if missing.
        // Create the table if it doesn't exist
        $create_table = "CREATE TABLE IF NOT EXISTS bac_log (
            id INT(6) UNSIGNED AUTO_INCREMENT PRIMARY KEY,
            user_id INT(6),
            target_id INT(6),
            ip_address VARCHAR(50),
            action VARCHAR(50),
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )"; // Schema for bac_log.
        mysqli_query($GLOBALS["___mysqli_ston"], $create_table); // Runs table creation.
    } // Ends table check.
    
    $query = "INSERT INTO bac_log (user_id, target_id, ip_address, action) 
              VALUES (?, ?, ?, ?)"; // Prepared insert for access attempt.
    $stmt = mysqli_prepare($GLOBALS["___mysqli_ston"], $query); // Prepares insert statement.
    if ($stmt) { // Checks statement preparation.
        mysqli_stmt_bind_param($stmt, "iiss", $user_id, $target_id, $ip, $action); // Binds user_id, target_id, IP, and action.
        mysqli_stmt_execute($stmt); // Executes insert.
        mysqli_stmt_close($stmt); // Closes statement.
    } // Ends statement check.
} // Ends logAccessAttempt.

function logSecurityEvent($action, $target_id, $user_id, $details = '') // Logs security events including optional details text.
{
    // Ensure target_id is a valid integer
    $target_id = intval($target_id); // Casts target_id to integer.
    
    // Get IP address
    $ip = isset($_SERVER['HTTP_X_FORWARDED_FOR']) ? $_SERVER['HTTP_X_FORWARDED_FOR'] : $_SERVER['REMOTE_ADDR']; // Reads client IP.
    
    // First check if the bac_log table exists
    $check_table = "SHOW TABLES LIKE 'bac_log'"; // Checks if bac_log exists.
    $table_exists = mysqli_query($GLOBALS["___mysqli_ston"], $check_table); // Runs table check.
    
    if ($table_exists && mysqli_num_rows($table_exists) == 0) { // Creates bac_log if absent.
        // Create the table if it doesn't exist
        $create_table = "CREATE TABLE IF NOT EXISTS bac_log (
            id INT(6) UNSIGNED AUTO_INCREMENT PRIMARY KEY,
            user_id INT(6),
            target_id INT(6),
            ip_address VARCHAR(50),
            action VARCHAR(50),
            details TEXT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )"; // Schema including details column.
        mysqli_query($GLOBALS["___mysqli_ston"], $create_table); // Creates table.
    } // Ends table check.
    
    // Check if details column exists
    $check_column = "SHOW COLUMNS FROM bac_log LIKE 'details'"; // Checks if details column is present.
    $column_exists = mysqli_query($GLOBALS["___mysqli_ston"], $check_column); // Runs column check.
    
    if ($column_exists && mysqli_num_rows($column_exists) == 0) { // Adds details column if missing.
        // Add details column if it doesn't exist
        $add_column = "ALTER TABLE bac_log ADD COLUMN details TEXT"; // SQL to add details column.
        mysqli_query($GLOBALS["___mysqli_ston"], $add_column); // Alters table schema.
    } // Ends column check.
    
    $query = "INSERT INTO bac_log (user_id, target_id, ip_address, action, details) 
              VALUES (?, ?, ?, ?, ?)"; // Prepared insert with details.
    $stmt = mysqli_prepare($GLOBALS["___mysqli_ston"], $query); // Prepares insert statement.
    if ($stmt) { // Checks statement preparation.
        mysqli_stmt_bind_param($stmt, "iisss", $user_id, $target_id, $ip, $action, $details); // Binds all five values.
        mysqli_stmt_execute($stmt); // Executes insert.
        mysqli_stmt_close($stmt); // Closes statement.
    } // Ends statement check.
} // Ends logSecurityEvent.

function checkForSuspiciousActivity($user_id, $target_id) // Flags suspicious behavior after 5+ unauthorized attempts in an hour.
{
    $timeframe = 3600; // 1 hour // Lookback window in seconds.
    $threshold = 5; // Number of unauthorized attempts that triggers an alert log.

    $query = "SELECT COUNT(*) as attempt_count 
              FROM bac_log 
              WHERE user_id = ? 
              AND timestamp > DATE_SUB(NOW(), INTERVAL ? SECOND) 
              AND action = 'unauthorized_access'"; // Counts recent unauthorized_access entries for this user.

    $stmt = mysqli_prepare($GLOBALS["___mysqli_ston"], $query); // Prepares count query.
    if ($stmt) { // Checks statement preparation.
        mysqli_stmt_bind_param($stmt, "ii", $user_id, $timeframe); // Binds user_id and timeframe.
        mysqli_stmt_execute($stmt); // Executes query.
        $result = mysqli_stmt_get_result($stmt); // Fetches result set.
        $row = mysqli_fetch_assoc($result); // Reads count row.
        mysqli_stmt_close($stmt); // Closes statement.

        if ($row['attempt_count'] >= $threshold) { // Checks if threshold was reached.
            // Log high-severity security event
            logSecurityEvent(
                'suspicious_activity',
                $target_id,
                $user_id,
                'Multiple unauthorized access attempts detected'
            ); // Records a suspicious_activity event.
        } // Ends threshold check.
    } // Ends statement check.
}
?> // Closes PHP.
```

### Payload & Why It Works
* **Test / Attack Scenario:** Trying `?action=view&user_id=2` as a non-admin user with ID `1` is denied (`Access denied. Insufficient privileges.`), and repeating requests quickly hits `Too many requests. Please try again later.`
* **Why it works / behaves this way:**
  * Authorization checks `$current_user_id === $id` and enforces `(user_id = ? OR ? = 'admin')` in the SQL query using prepared statements.
  * Rate limiting counts rows in `bac_log` within a 300-second window and blocks further attempts once `$max_attempts` (`10`) is reached.
  * Output fields are passed through `htmlspecialchars(..., ENT_QUOTES, 'UTF-8')`.

### Why the weak spot matters
This is much more thoughtful defense-in-depth. —prepared queries, explicit authorization checks, rate limiting, and audit logs. Just keep a sharp eye on small details in production: `display_errors = 1` can leak internal paths/errors if something breaks, and trusting `HTTP_X_FORWARDED_FOR` directly without a trusted reverse-proxy check lets callers spoof their logged IP address.

---

## 3. Cookie-Based Identity Check (`low_3.php`)

### What this code is doing
This script fetches the current user's ID and role via string-concatenated SQL, validates `user_id` as digits, checks if the target user exists, and then decides whether to show the profile by comparing `$_GET['user_id']` against `$_COOKIE['user_id']`. It also sets and displays a `user_role` cookie and logs attempts into `bac_log`.

### Line-by-line notes
```php
<?php // Opens PHP processing.
if (!defined('DVWA_WEB_PAGE_TO_ROOT')) { // Checks if root path constant is defined.
    define('DVWA_WEB_PAGE_TO_ROOT', '../../../'); // Defines path to root.
} // Closes constant check.

// Get current user's ID
$query = "SELECT user_id, role FROM users WHERE user = '" . dvwaCurrentUser() . "';"; // Gets current user info.
$result = mysqli_query($GLOBALS["___mysqli_ston"], $query); // Runs the raw query directly.
$row = ($result && mysqli_num_rows($result) > 0) ? mysqli_fetch_assoc($result) : array('user_id' => 0, 'role' => ''); // Gets user row or default values.
$current_user_id = intval($row['user_id']); // Converts current user ID to integer.
$role = $row['role']; // Stores role from database.

// Slightly better access control (but still vulnerable)
$html = ""; // Initializes HTML output string.
if (isset($_GET['action']) && isset($_GET['user_id'])) { // Checks that action and user_id are present in GET.
    if (!preg_match('/^\d+$/', $_GET['user_id'])) { // Ensures user_id consists only of digits.                                         📝// delemiter \d means digit + means repeatation. $ marks eng
        $html .= "<p>Invalid user ID format. Please enter a number.</p>"; // Shows invalid format message.
    } else { // Continues with digit-only user_id.
        $id = intval($_GET['user_id']); // Converts user_id to integer.
        
        // Check if user exists first
        $check_query = "SELECT user_id FROM users WHERE user_id = $id"; // Checks whether user_ID exists.
        $check_result = mysqli_query($GLOBALS["___mysqli_ston"], $check_query); // Runs existence query.
        $user_exists = ($check_result && mysqli_num_rows($check_result) > 0); // True if target user exists.
        
        if (!$user_exists) { // Runs if no user matches $id.
            $html .= "<p>No user found with ID: {$id}</p>"; // Displays not-found message.
        } else { // Runs if target user exists.
            // "Secure" check that's still vulnerable
            if (isset($_COOKIE['user_id'])) { // Checks whether a user_id cookie is sent by the browser.
                $cookie_id = intval($_COOKIE['user_id']); // Reads the client-supplied cookie value as an integer.
                
                if ($id == $cookie_id) { // Compares requested ID against the cookie value—not verified server session state.
                    // Access granted
                    $query = "SELECT first_name, last_name, user_id, avatar FROM users WHERE user_id = $id;"; // Queries profile fields for $id.
                    $result = mysqli_query($GLOBALS["___mysqli_ston"], $query); // Executes profile query.
                    
                    if ($result && mysqli_num_rows($result) > 0) { // Checks that profile data was found.
                        $row = mysqli_fetch_assoc($result); // Fetches the profile row.
                        $html .= "
                            <div class=\"profile-info\">
                                <h3>User Profile</h3>
                                <p>User ID: {$row['user_id']}</p>
                                <p>Name: {$row['first_name']} {$row['last_name']}</p>
                                <p>Avatar: {$row['avatar']}</p>
                                <!-- Hint: Cookies can be modified by users... -->
                            </div>"; // Outputs profile fields without HTML encoding.
                    } // Ends result check.
                } else { // Runs if $id doesn't match $_COOKIE['user_id'].
                    $html .= "<p>Access denied. You can only view your own profile.</p>"; // Denies access.
                } // Ends cookie comparison.
            } else { // Runs if $_COOKIE['user_id'] wasn't sent.
                $html .= "<p>Access denied. No user_id cookie found.</p>"; // Tells user the cookie is missing.
            } // Ends cookie check.
        } // Ends user-exists branch.
        
        // Log access attempts
        try { // Wraps logging in a try block.
            // First check if the bac_log table exists
            $check_table = "SHOW TABLES LIKE 'bac_log'"; // Checks if bac_log exists.
            $table_exists = mysqli_query($GLOBALS["___mysqli_ston"], $check_table); // Runs table check.
            
            if ($table_exists && mysqli_num_rows($table_exists) == 0) { // Creates bac_log if missing.
                // Create the table if it doesn't exist
                $create_table = "CREATE TABLE IF NOT EXISTS bac_log (
                   id INT(6) UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                    user_id INT(6) NULL,
                    target_id INT(6) NULL,
                    ip_address VARCHAR(50) NULL,
                    action VARCHAR(50) NULL,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )"; // Defines log table structure.
                mysqli_query($GLOBALS["___mysqli_ston"], $create_table); // Creates table.
            } // Ends table check.
            
            // Log the access attempt
            $ip = isset($_SERVER['HTTP_X_FORWARDED_FOR']) ? $_SERVER['HTTP_X_FORWARDED_FOR'] : $_SERVER['REMOTE_ADDR']; // Gets client IP.
            $target_id = $user_exists ? $id : 0; // Uses 0 when target user doesn't exist.
            $log_query = "INSERT INTO bac_log (user_id, target_id, ip_address) VALUES 
                        ({$current_user_id}, {$target_id}, '{$ip}')"; // Inserts log entry via string interpolation.
            mysqli_query($GLOBALS["___mysqli_ston"], $log_query); // Runs insert query.
        } catch (Exception $e) { // Catches exceptions during logging.
            // Silently fail if logging doesn't work
        } // Ends try/catch.
    } // Ends digit check.
} // Ends GET parameter check.

// Show current user's role for context
$role = isset($_COOKIE['user_role']) ? $_COOKIE['user_role'] : 'regular_user'; // Reads user_role cookie or defaults to regular_user.
$html .= "<div class='info-banner'>Current Role: {$role}</div>"; // Displays current role banner (unencoded).

// Set initial role cookie if not exists
if (!isset($_COOKIE['user_role'])) { // Checks if user_role cookie isn't set yet.
    setcookie('user_role', 'regular_user', time() + 3600, '/'); // Sets a 1-hour cookie defaulting to regular_user.
} // Ends cookie initialization.
?> // Closes PHP.
```

### Payload & Why It Works
* **Payload / Request:** Send `?action=view&user_id=2` along with the cookie `user_id=2` (for example via browser DevTools or `curl -b "user_id=2"`).
* **Why it works:**
  * Cookies live on the user's browser, so the user has full control to edit or forge `$_COOKIE['user_id']`.
  * The script checks `$id == $cookie_id` instead of comparing against a server-trusted authenticated identity, so setting `user_id=2` in the cookie makes the check pass for profile `2`.
  * Also, `$current_user_id` was already queried from the database at the top, yet the authorization check ignored it in favor of the client-controlled cookie.

### Why the weak spot matters
Never let the client hand you their own ID badge in a cookie and ask you to trust it. Anything stored in a cookie can be altered by the user, and notice too that the SQL queries here concatenate variables directly rather than using prepared statements, and profile/role values aren't HTML-encoded.

---

## 4. Predictable Query Token Check (`medium_3.php`)

### What this code is doing
This file gets the current user's ID, checks if `action` and `user_id` are digits, checks if the target user exists, and grants profile access whenever `$_GET['token']` equals the hardcoded string `'user_token'`. It also logs access attempts into `bac_log`.

### Line-by-line notes
```php
<?php // Opens PHP processing.
if (!defined('DVWA_WEB_PAGE_TO_ROOT')) { // Checks if the root path constant is defined.
    define('DVWA_WEB_PAGE_TO_ROOT', '../../../'); // Sets relative path to root.
} // Closes constant check.

// Get current user's ID
$query = "SELECT user_id FROM users WHERE user = '" . dvwaCurrentUser() . "';"; // Gets current user's user_id.
$result = mysqli_query($GLOBALS["___mysqli_ston"], $query); // Runs the query.
$current_user_id = ($result && mysqli_num_rows($result) > 0) ? mysqli_fetch_assoc($result)['user_id'] : 0; // Fetches current user's ID or 0 if not found.

// Basic attempt at access control (but easily bypassed)
$html = ""; // Initializes output HTML string.
if (isset($_GET['action']) && isset($_GET['user_id'])) { // Checks that action and user_id exist in the URL query.
    if (!preg_match('/^\d+$/', $_GET['user_id'])) { // Ensures user_id contains only digits.
        $html .= "<p>Invalid user ID format. Please enter a number.</p>"; // Displays format error.
    } else { // Continues with digit-only user_id.
        $id = $_GET['user_id']; // Captures requested user_id (still a string here).
        $user_exists = false; // Initializes target existence flag.
        
        // Check if user exists first
        $check_query = "SELECT user_id FROM users WHERE user_id = '$id'"; // Gets user_id from user_id.
        $check_result = mysqli_query($GLOBALS["___mysqli_ston"], $check_query); // Runs existence query.
        $user_exists = ($check_result && mysqli_num_rows($check_result) > 0); // True if target user exists.
        
        // "Secure" check that's easily bypassed
        if (isset($_GET['token']) && $_GET['token'] == 'user_token') { // Checks if GET parameter "token" equals the static literal "user_token".
            if ($user_exists) { // Confirms the target user exists before loading profile data.
                $query = "SELECT first_name, last_name, user_id, avatar FROM users WHERE user_id = '$id';"; // Fetches target user's profile info.
                $result = mysqli_query($GLOBALS["___mysqli_ston"], $query); // Executes profile query.
                
                if ($result && mysqli_num_rows($result) > 0) { // Checks that a profile record was returned.
                    $row = mysqli_fetch_assoc($result); // Reads profile row into $row.
                    $html .= "
                        <div class=\"profile-info\">
                            <h3>User Profile</h3>
                            <p>User ID: {$row['user_id']}</p>
                            <p>Name: {$row['first_name']} {$row['last_name']}</p>
                            <p>Avatar: {$row['avatar']}</p>
                            <!-- Hint: This token check isn't very secure... -->
                        </div>"; // Renders profile fields directly into HTML without encoding.
                } // Ends result check.
            } else { // Runs when target user ID doesn't exist.
                $html .= "<p>No user found with ID: {$id}</p>"; // Displays not-found message.
            } // Ends $user_exists check.
        } else { // Runs when token is missing or doesn't match "user_token".
            $html .= "<p>Access denied. Valid token required. <!-- Try using token=user_token --></p>"; // Denies access and leaves a hint comment.
        } // Ends token check.
        
        // Log access attempts
        try { // Wraps logging in a try block.
            // First check if the bac_log table exists
            $check_table = "SHOW TABLES LIKE 'bac_log'"; // Checks whether bac_log table exists.
            $table_exists = mysqli_query($GLOBALS["___mysqli_ston"], $check_table); // Runs table check.
            
            if ($table_exists && mysqli_num_rows($table_exists) == 0) { // Creates bac_log if it doesn't exist.
                // Create the table if it doesn't exist
                $create_table = "CREATE TABLE IF NOT EXISTS bac_log (
                    id INT(6) UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                    user_id INT(6) NULL,
                    target_id INT(6) NULL,
                    ip_address VARCHAR(50) NULL,
                    action VARCHAR(50) NULL,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )"; // Schema for bac_log.
                mysqli_query($GLOBALS["___mysqli_ston"], $create_table); // Executes table creation.
            } // Ends table check.
            
            // Log the access attempt - only log numeric target_id
            $ip = isset($_SERVER['HTTP_X_FORWARDED_FOR']) ? $_SERVER['HTTP_X_FORWARDED_FOR'] : $_SERVER['REMOTE_ADDR']; // Reads client IP.
            $target_id = $user_exists ? $id : 0; // Sets target_id to 0 if user wasn't found.
            $log_query = "INSERT INTO bac_log (user_id, target_id, ip_address) VALUES 
                        ({$current_user_id}, {$target_id}, '{$ip}')"; // Inserts access attempt into bac_log.
            mysqli_query($GLOBALS["___mysqli_ston"], $log_query); // Runs insert query.
        } catch (Exception $e) { // Catches logging errors.
            // Silently fail if logging doesn't work
        } // Ends try/catch.
    } // Ends digit check.
} // Ends GET parameter check.
?> // Closes PHP.
```

### Payload & Why It Works
* **Payload:** `?action=view&user_id=2&token=user_token`
* **Why it works:**
  * The check `$_GET['token'] == 'user_token'` compares against a hardcoded, static string rather than a per-user, per-session, or per-object authorization check.
  * Once `token=user_token` is supplied, there is no check comparing `$current_user_id` to `$id` or verifying ownership/permissions—so any valid `user_id` can be viewed.
  * Even though `$current_user_id` is fetched at the top of the file, it is never used to restrict which profile `$id` is allowed to read.

### Why the weak spot matters
A static secret word like `'user_token'` isn't real access control, —it's just a password everyone shares, and it doesn't ask *who* is asking for *which* record. Proper authorization always checks the authenticated user's identity and permission for that exact resource on the server, alongside parameterized queries and output encoding.