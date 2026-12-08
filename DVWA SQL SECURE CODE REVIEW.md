# DVWA SQL Injection: Secure Code Review

This review covers the same feature at four security levels. The feature takes a user ID and displays a name. Each level fails (or holds) in a different way.

> Practiced on DVWA, a deliberately vulnerable lab application. Only test systems you are authorized to test.

| Level | Input from | Defense | Injectable? | Why |
|---|---|---|---|---|
| Low | URL or form | None | Yes | Input goes directly into the query |
| Medium | POST form | Escaping | Yes | No quotes around the value |
| High | Session | `LIMIT 1` | Yes | Session data is still user data |
| Impossible | URL | Prepared statement | No | Data is kept separate from SQL |

---

## Low

```php
<?php // start PHP
if( isset( $_REQUEST[ 'Submit' ] ) ) { // was Submit sent?
    // Get input
    $id = $_REQUEST[ 'id' ]; // GET id param from URL and store in $id
    switch ($_DVWA['SQLI_DB']) {  // Check which database DVWA is configured to use
        case MYSQL: // MySQL path
            // Check database
            $query  = "SELECT first_name, last_name FROM users WHERE user_id = '$id';"; // VULNERABLE: input is concatenated into SQL
            $result = mysqli_query($GLOBALS["___mysqli_ston"],  $query ) or die( '<pre>' . ((is_object($GLOBALS["___mysqli_ston"])) ? mysqli_error($GLOBALS["___mysqli_ston"]) : (($___mysqli_res = mysqli_connect_error()) ? $___mysqli_res : false)) . '</pre>' ); // run query; ISSUE: shows DB errors
            // Get results
            while( $row = mysqli_fetch_assoc( $result ) ) { // loop all rows till failure as associative array and store in $row
                // Get values
                $first = $row["first_name"]; // first name
                $last  = $row["last_name"]; // last name
                // .= means append to existing string, <pre> means preformatted text which preserves, <br /> means line break
                $html .= "<pre>ID: {$id}<br />First name: {$first}<br />Surname: {$last}</pre>"; // show result
            } // end loop
            mysqli_close($GLOBALS["___mysqli_ston"]); // close connection
            break; // done
        case SQLITE: // SQLite path
            global $sqlite_db_connection; // use shared connection
            #$sqlite_db_connection = new SQLite3($_DVWA['SQLITE_DB']);
            #$sqlite_db_connection->enableExceptions(true);
            $query  = "SELECT first_name, last_name FROM users WHERE user_id = '$id';"; // VULNERABLE: same flaw
            #print $query;
            try { // Attempt to execute the code inside.
                $results = $sqlite_db_connection->query($query); // run query using shared connection and store results in $results
            } catch (Exception $e) { // if it fails stores to $e. Exception is a built-in class that represents an error. $e is a variable that stores the error message.
                echo 'Caught exception: ' . $e->getMessage(); // show error
                exit(); // exit
            }
            if ($results) { // query worked?
                while ($row = $results->fetchArray()) { // loop all rows
                    // Get values
                    $first = $row["first_name"]; // first name
                    $last  = $row["last_name"]; // last name
                    // Feedback for end user
                    $html .= "<pre>ID: {$id}<br />First name: {$first}<br />Surname: {$last}</pre>"; // show result as preformatted text
                } // end loop
            } else { // query failed
                echo "Error in fetch ".$sqlite_db->lastErrorMsg(); // show error
            } // end if
            break; // done
    } // end switch
} // end if
?>
```

**What makes this level different:** Nothing stands in the way of the input. A `'` closes the string, and the rest is read as SQL.

```
1' OR '1'='1   →   WHERE user_id = '1' OR '1'='1'   →   every user
```

**Why this happens:**

- `OR` means either condition can be true.
- `'1'='1'` is always true.
- The database therefore no longer needs a matching `user_id` to return a row.

---

## Medium

```php
<?php // start PHP
if( isset( $_POST[ 'Submit' ] ) ) { // form sent by POST?
    // Get input
    $id = $_POST[ 'id' ]; // user input
    $id = mysqli_real_escape_string($GLOBALS["___mysqli_ston"], $id); // NOTE: escapes special characters like quotes, but SQL injection may still be possible if the input is used unsafely in a query
    switch ($_DVWA['SQLI_DB']) { // this line checks which database is being used
        case MYSQL: // MySQL path
            $query  = "SELECT first_name, last_name FROM users WHERE user_id = $id;"; // VULNERABLE: no quotes around $id
            $result = mysqli_query($GLOBALS["___mysqli_ston"], $query) or die( '<pre>' . mysqli_error($GLOBALS["___mysqli_ston"]) . '</pre>' ); // run it; ISSUE: leaks errors
            // Get results
            while( $row = mysqli_fetch_assoc( $result ) ) { // loop all rows as associative array till done
                // Display values
                $first = $row["first_name"]; // first name
                $last  = $row["last_name"]; // last name
                // Feedback for end user
                $html .= "<pre>ID: {$id}<br />First name: {$first}<br />Surname: {$last}</pre>"; // shows result as HTML for user
            }
            break; // it worked, done
        case SQLITE: // SQLite path
            global $sqlite_db_connection; // use shared connection
            $query  = "SELECT first_name, last_name FROM users WHERE user_id = $id;"; // VULNERABLE: same flaw
            #print $query;
            try { // try this
                $results = $sqlite_db_connection->query($query); // run query
            } catch (Exception $e) { // if it fails
                echo 'Caught exception: ' . $e->getMessage(); // ISSUE: error is shown to the user
                exit(); // stop
            } // end catch
            if ($results) { // query worked?
                while ($row = $results->fetchArray()) { // loop all rows till done as associative array
                    // Get values
                    $first = $row["first_name"]; // first name
                    $last  = $row["last_name"]; // last name
                    // Feedback for end user
                    $html .= "<pre>ID: {$id}<br />First name: {$first}<br />Surname: {$last}</pre>"; // shows result as HTML for user
                } // end loop
            } else { // query failed
                echo "Error in fetch ".$sqlite_db->lastErrorMsg(); // show error
            } // end if
            break; // done
    } // end switch
} // end if
// This is used later on in the index.php page
// Setting it here so we can close the database connection in here like in the rest of the source scripts
$query  = "SELECT COUNT(*) FROM users;"; // count users
$result = mysqli_query($GLOBALS["___mysqli_ston"],  $query ) or die( '<pre>' . ((is_object($GLOBALS["___mysqli_ston"])) ? mysqli_error($GLOBALS["___mysqli_ston"]) : (($___mysqli_res = mysqli_connect_error()) ? $___mysqli_res : false)) . '</pre>' ); // run count
$number_of_rows = mysqli_fetch_row( $result )[0]; // save the number
mysqli_close($GLOBALS["___mysqli_ston"]); // close connection
?>
```

**Why escaping does not help here:**

- `mysqli_real_escape_string()` escapes special characters such as quotes.
- However, the SQL query uses `$id` without surrounding quotes.
- An attacker therefore does not need to escape out of a quoted string to alter the SQL logic.

**Security reality:**

- GET parameters can be modified using Burp Suite.
- POST parameters can also be modified using Burp Suite.
- Both can carry malicious input.

```
1 OR 1=1   →   WHERE user_id = 1 OR 1=1   →   every user
```

---

## High

```php
<?php // start PHP
if( isset( $_SESSION [ 'id' ] ) ) { // is an ID saved in session?
    // Get input
    $id = $_SESSION[ 'id' ]; // ISSUE: originally typed by the user
    switch ($_DVWA['SQLI_DB']) { // which database?
        case MYSQL: // MySQL path
            // Check database
            $query  = "SELECT first_name, last_name FROM users WHERE user_id = '$id' LIMIT 1;"; // VULNERABLE: LIMIT 1 restricts results to one row but does not prevent SQL injection; an attacker may also comment out LIMIT 1 through SQL injection.
            $result = mysqli_query($GLOBALS["___mysqli_ston"], $query ) or die( '<pre>Something went wrong.</pre>' ); // GOOD: hides error details
            // Get results
            while( $row = mysqli_fetch_assoc( $result ) ) { // loop all rows
                // Get values
                $first = $row["first_name"]; // first name
                $last  = $row["last_name"]; // last name
                // Feedback for end user
                $html .= "<pre>ID: {$id}<br />First name: {$first}<br />Surname: {$last}</pre>"; // show result
            } // end loop
            ((is_null($___mysqli_res = mysqli_close($GLOBALS["___mysqli_ston"]))) ? false : $___mysqli_res); // close connection
            break; // done
        case SQLITE: // SQLite path
            global $sqlite_db_connection; // Make the existing SQLite database connection variable accessible inside this function or scope so it can be reused instead of creating a new connection
            $query  = "SELECT first_name, last_name FROM users WHERE user_id = '$id' LIMIT 1;"; // VULNERABLE: same flaw
            #print $query;
            try { // try this
                $results = $sqlite_db_connection->query($query); // run query
            } catch (Exception $e) { // if it fails
                echo 'Caught exception: ' . $e->getMessage(); // ISSUE: leaks error here
                exit(); // stop
            } // end catch
            if ($results) { // query worked?
                while ($row = $results->fetchArray()) { // loop all rows
                    // Get values
                    $first = $row["first_name"]; // first name
                    $last  = $row["last_name"]; // last name
                    // Feedback for end user
                    $html .= "<pre>ID: {$id}<br />First name: {$first}<br />Surname: {$last}</pre>"; // show result
                } // end loop
            } else { // query failed
                echo "Error in fetch ".$sqlite_db->lastErrorMsg(); // show error
            } // end if
            break; // done
    } // end switch
} // end if
?>
```

**What makes this level different:** The input takes an indirect route. The user types it on one page, it is saved in the session, and this page uses it. `LIMIT 1` can be commented out.

```
input page → session → query
' UNION SELECT user, password FROM users#   →   # comments out LIMIT 1, still returns all results
```

The `#` comment marker is for MySQL. Use `-- ` on SQLite.

---

## Impossible

```php
<?php // start PHP
if( isset( $_GET[ 'Submit' ] ) ) { // was Submit sent?
    // Check Anti-CSRF token
    checkToken( $_REQUEST[ 'user_token' ], $_SESSION[ 'session_token' ], 'index.php' ); // GOOD: blocks forged requests
    // Get input
    $id = $_GET[ 'id' ]; // user input
    // Was a number entered?
    if(is_numeric( $id )) { // GOOD: numbers only
        $id = intval ($id); // GOOD: converts to integer
        switch ($_DVWA['SQLI_DB']) { // which database?
            case MYSQL: // MySQL path
                // Check the database
                $data = $db->prepare( 'SELECT first_name, last_name FROM users WHERE user_id = (:id) LIMIT 1;' ); // GOOD: :id acts as a parameter placeholder, so SQL injection is not possible here.
                $data->bindParam( ':id', $id, PDO::PARAM_INT ); // GOOD: PDO (PHP Data Objects) is told to treat the parameter as an integer.
                $data->execute(); // run it
                $row = $data->fetch(); // get one row
                // Make sure only 1 result is returned
                if( $data->rowCount() == 1 ) { // exactly one?
                    // Get values
                    $first = $row[ 'first_name' ]; // first name
                    $last  = $row[ 'last_name' ]; // last name
                    // Feedback for end user
                    $html .= "<pre>ID: {$id}<br />First name: {$first}<br />Surname: {$last}</pre>"; // show result as preformatted message to user.
                } // end if
                break; // done
            case SQLITE: // SQLite path
                global $sqlite_db_connection; // use shared connection
                $stmt = $sqlite_db_connection->prepare('SELECT first_name, last_name FROM users WHERE user_id = :id LIMIT 1;' ); // GOOD: placeholder
                $stmt->bindValue(':id',$id,SQLITE3_INTEGER); // GOOD: bind as number
                $result = $stmt->execute(); // run it
                $result->finalize(); // NOTE: bug, closes the result before reading
                if ($result !== false) { // query worked?
                    // There is no way to get the number of rows returned
                    // This checks the number of columns (not rows) just
                    // as a precaution, but it won't stop someone dumping
                    // multiple rows and viewing them one at a time.
                    $num_columns = $result->numColumns(); // count columns
                    if ($num_columns == 2) { // expect two
                        $row = $result->fetchArray(); // get row
                        // Get values
                        $first = $row[ 'first_name' ]; // first name
                        $last  = $row[ 'last_name' ]; // last name
                        // Feedback for end user
                        $html .= "<pre>ID: {$id}<br />First name: {$first}<br />Surname: {$last}</pre>"; // show result
                    } // end if
                } // end if
                break; // done
        } // end switch
    } // end number check
} // end if
// Generate Anti-CSRF token
generateSessionToken(); // new token for next request
?>
```

**What makes this level different:** SQL injection through the bound `:id` parameter is prevented because the SQL query is prepared first, and the user's input is supplied separately rather than concatenated into the SQL statement.

- `is_numeric($id)` checks whether the supplied input represents a numeric value.

- `intval($id)` converts the accepted input into an integer.

- `prepare()` prepares the SQL query using a named placeholder (`:id`).

- `bindParam()` or `bindValue()` associates the PHP variable or value with the SQL placeholder.

- `PDO::PARAM_INT` tells PDO (PHP Data Objects) to bind the parameter as an integer. PDO acts as a database communication interface between PHP and the database.

- `execute()` executes the prepared query using the supplied parameter.

**Regarding the result check:** The `numColumns()` function checks whether the query returned exactly two columns (`first_name` and `last_name`). However, it does not check the number of rows returned.

The concern about retrieving multiple rows is not exploitable through the `:id` parameter in this particular query because:

1. The parameter is properly bound, preventing SQL injection through user input.

2. `LIMIT 1` restricts the query to a maximum of one returned row.

Therefore, although the column-count check does not prevent multiple-row retrieval, the query itself already limits the result to one row.

---

## Takeaway

- Escaping is not enough.
- Moving input to POST or a session does not make it safe.
- Use prepared statements.
