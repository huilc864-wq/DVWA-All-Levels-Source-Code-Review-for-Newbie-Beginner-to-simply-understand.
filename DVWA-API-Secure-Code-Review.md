# DVWA API Vulnerabilities — Secure Code Review

A walk-through of DVWA's `API` challenge files — `low.php`, `medium.php`, `high.php`, `impossible.php` — written for someone reading PHP without a CS background. A quick note before diving in: these files build a *page* that then talks to a separate backend API using JavaScript (`fetch()` calls). So the PHP here is mostly "print HTML and JavaScript to the browser," and the real vulnerability usually lives in how the browser then talks to the API — not in the PHP itself. Each file has full code with a plain comment on every line, followed by: why it's broken, the payload, why it works, and the fix.

A couple of terms used throughout:
- **API** = Application Programming Interface — a set of URLs a program (not a human) can send requests to, usually getting back raw data (JSON) instead of a full web page.
- **Endpoint** = one specific URL/action an API offers, like "get a user" or "update a user."
- **JSON** = a simple text format for sending structured data, like `{"name": "bob", "level": 1}`.

---

## low.php

```php
<?php                                                              // PHP code starts
$errors = "";                                                      // Empty placeholder, never used below
$success = "";                                                     // Empty placeholder, never used below
$messages = "";                                                    // Empty placeholder, never used below

if ($_SERVER['REQUEST_METHOD'] == "POST") {                        // Checks whether this page itself received a POST (form submit)
}                                                                   // Empty body — nothing happens even if a POST arrives; leftover template code, not a bug by itself

$request_url = $_SERVER['REQUEST_URI'];                            // Reads the full path the browser requested, e.g. /vulnerabilities/api/low.php
$stripped_url = str_replace ("/vulnerabilities/api/", "", $request_url);   // Removes that fixed segment, leaving just the site's base path (often empty, or something like /DVWA)

// Appends a plain instructional paragraph to the page — this is the challenge quietly pointing at the real flaw
$html .= "
<p>
	Versioning is important in APIs, running multiple versions of an API can allow for backward compatibility and can allow new services to be added without affecting existing users. The downside to keeping old versions alive is when those older versions contain vulnerabilities.
</p>
";                                                                  // Closes the string; this hint is the whole challenge in one paragraph

// Appends the page's JavaScript — this is what actually talks to the API in the browser
$html .= "
<script>
	function update_username(user_json) {                          // Runs in the browser; fills the page with one user's details
		console.log(user_json);                                    // Prints the raw object the API returned to the browser console — handy for testing, since it shows exactly what fields came back
		var user_info = document.getElementById ('user_info');     // Finds the element that shows user details
		var name_input = document.getElementById ('name');         // Finds the text box that shows/edits the name

		if (user_json.name == '') {                                 // If no name was returned
			user_info.innerHTML = 'User details: unknown user';    // Show a generic placeholder
			name_input.value = 'unknown';                          // Leave the box as 'unknown'
		} else {                                                    // If a name was returned
			if (user_json.level == 0) {                            // level 0 marks an admin account in this app
				level = 'admin';                                   // Label it 'admin'
			} else {                                                // Any other level value
				level = 'user';                                    // Label it 'user'
			}
			user_info.innerHTML = 'User details: ' + user_json.name + ' (' + level + ')';   // Shows the name and role together
			name_input.value = user_json.name;                     // Fills the box with the name
		}

		const message_line = document.getElementById ('message');  // Finds the hidden 'you solved it' banner
		if (user_json.id == 2 && user_json.level == 0) {            // Only true for user id 2 specifically, if they are admin
			message_line.style.display = 'block';                  // Reveals the success banner
		} else {                                                    // Otherwise
			message_line.style.display = 'none';                   // Keeps it hidden
		}
	}

	function get_users() {                                          // Asks the API for the list of users
		const url = '" . $stripped_url . "/vulnerabilities/api/v2/user/';   // Builds the request address — hard-coded to call version 'v2', with no specific user id, so it asks for everyone at once
		 
		fetch(url, { 
				method: 'GET',                                      // A plain read-only request, no special auth header added here
			}) 
			.then(response => { 
				if (!response.ok) { 
					throw new Error('Network response was not ok'); 
			} 
			return response.json();                                 // Turns the raw response into a usable JavaScript object
			}) 
			.then(data => { 
				loadTableData(data);                                // Hands the whole list of users to the table-building function
			}) 
			.catch(error => { 
				console.error('There was a problem with your fetch operation:', error); 
		}); 
	}

	HTMLTableRowElement.prototype.insert_th_Cell = function(index) {   // A small helper added to every table row: inserts a header cell (<th>) instead of a plain one
		let cell = this.insertCell(index)
		, c_th = document.createElement('th');
		cell.replaceWith(c_th);
		return c_th;
	}

	function loadTableData(items) {                                 // Builds the on-page table from whatever the API sent back
		const table = document.getElementById('table');            // The empty table already on the page
		const tableHead = table.createTHead();                      // Creates its header section
		const row = tableHead.insertRow(0);                         // Adds a header row

		item = items[0];                                            // Looks only at the FIRST user record to decide what columns to show
		Object.keys(item).forEach(function(k){                     // For every field name found on that first record...
			let cell = row.insert_th_Cell(-1);                     // ...add a column header for it
			cell.innerHTML = k;                                    // Labels the column with whatever that field is called — no filtering of which fields are "allowed"
			if (k == 'password') {                                 // If one of those fields happens to be named 'password'
				successDiv = document.getElementById ('message');  // Grab the hidden success banner
				successDiv.style.display = 'block';                // Reveal it — the page itself tells you when you've won
			}
		});

		const tableBody = document.getElementById('tableBody');    // The empty table body

		items.forEach( item => {                                   // For every user record returned
			let row = tableBody.insertRow();                       // Add a row
			for (const [key, value] of Object.entries(item)) {     // For every field on that record
				let cell = row.insertCell(-1);                     // Add a cell
				cell.innerHTML = value;                            // Print the raw value straight into the page, whatever it is — password hash included, if the server sent one
			}
		});
	}
	</script>
";                                                                  // Closes the string and appends the whole script block to the page

// Appends the empty table, the hint text, the success banner, and the script tag that auto-runs the fetch
$html .= "

<table id='table' class=''>                                        <!-- The table the script above fills in; it starts completely empty -->
  <thead>
    <tr id='tableHead'>
    </tr>
  </thead>
  <tbody id='tableBody'></tbody>
</table>


		<p>
			Look at the call used to create this table and see if you can exploit it to return some additional information.
		</p>                                                        <!-- The challenge's own hint, pointing straight at the get_users() call above -->
		<div class='success' style='display:none' id='message'>Well done, you found the password hashes.</div>   <!-- States in advance exactly what you're meant to find -->
		<script>
			get_users();                                            // Runs the instant the page finishes loading — no click, no login prompt, nothing required from the visitor
		</script>
";                                                                  // Closes the string and appends it all to the page

?>
```

**Why it's vulnerable:** Two separate problems are stacked here, and the hint paragraph at the top names one of them outright — API versioning. The page's own JavaScript always calls `v2`, the "current" version of the users endpoint. But the challenge's premise is that an older version, `v1`, is still sitting there live on the server, never switched off. If `v2` was built to stop returning sensitive fields like password hashes but `v1` was never updated or disabled, `v1` is a straight downgrade path back to the old, leakier behavior. On top of that, the front-end table code doesn't care what fields a response contains — `Object.keys(item).forEach(...)` just builds a column for whatever key names show up. There's no allow-list of "safe" fields anywhere; the page trusts the API completely and displays whatever it's handed.

**The payload:** Open the browser's dev tools console on this page and run:
```js
fetch('/vulnerabilities/api/v1/user/').then(r => r.json()).then(console.log)
```
(adjust the path if DVWA is installed in a subfolder, same as the page's own `stripped_url` logic does). Or simply visit that URL directly in the browser, since it's a plain GET request.

**Why it works:** Nothing on the server blocks requests to `v1` — it was left running for "backward compatibility," per the hint text, with no expiry date and no extra checks bolted onto it compared to `v2`. Since `v1` happens to include the `password` field in its response (something `v2` was specifically changed to leave out), you get back a JSON array where every user object has a `password` key sitting right next to the name. The page's own display logic (built for `v2`'s output) still works perfectly on `v1`'s data — it was never written to filter fields, so it just adds a `password` column and shows the hashes, exactly as the success banner promises.

**The fix, in plain terms:** Don't leave old API versions reachable once a newer one replaces them — either shut them off (so a request to `v1` gets a clean "gone" response) or make sure every version, old and new, goes through the same, current rules about what data it's allowed to return. Separately, the frontend table code is also worth hardening: a page that blindly displays every field a server sends back has no safety net at all if the server ever makes a mistake — it should only render fields it explicitly expects, never "whatever came back."

---

## medium.php

```php
<?php                                                               // PHP code starts

$request_url = $_SERVER['REQUEST_URI'];                             // Reads the full requested path
$stripped_url = str_replace ("/vulnerabilities/api/", "", $request_url);   // Strips that fixed segment, leaving the site's base path

// Appends the page's JavaScript
$html .= "
	<script>
		function update_username(user_json) {                      // Runs in the browser; fills the page with the current user's details
			console.log(user_json);                                // Prints the raw returned object to the console
			var user_info = document.getElementById ('user_info'); // Finds the element that shows user details
			var name_input = document.getElementById ('name');     // Finds the name text box

			if (user_json.name == '') {                             // If no name came back
				user_info.innerHTML = 'User details: unknown user';   // Show a placeholder
				name_input.value = 'unknown';                       // Leave the box as 'unknown'
			} else {                                                // If a name did come back
				var level = 'unknown';                             // Default label before checking
				if (user_json.level == 0) {                        // level 0 means admin in this app
					level = 'admin';                                // Label it 'admin'
					successDiv = document.getElementById ('message');   // Grab the hidden success banner
					successDiv.style.display = 'block';            // Reveal it — this fires the instant the displayed user is level 0
				} else {                                            // Any other level
					level = 'user';                                 // Label it 'user'
				}
				user_info.innerHTML = 'User details: ' + user_json.name + ' (' + level + ')';   // Shows name and role
				name_input.value = user_json.name;                 // Fills the box with the current name
			}
		}

		function get_user() {                                       // Fetches the current user's own record
			const url = '" . $stripped_url . "/vulnerabilities/api/v2/user/2';   // Hard-coded to user id 2 — presumably 'you', the logged-in account
			 
			fetch(url, { 
					method: 'GET',                                  // A plain read request
				}) 
				.then(response => { 
					if (!response.ok) { 
						throw new Error('Network response was not ok'); 
				} 
				return response.json(); 
				}) 
				.then(data => { 
					update_username (data);                         // Displays whatever the API sent back for this user
				}) 
				.catch(error => { 
					console.error('There was a problem with your fetch operation:', error); 
			}); 
		}

		function update_name() {                                    // Sends a change to your own name
			const url = '" . $stripped_url . "/vulnerabilities/api/v2/user/2';   // Same user id 2 endpoint, but this time to write, not just read
			const name = document.getElementById ('name').value;   // Reads whatever text is currently in the name box
			const data = JSON.stringify({name: name});              // Builds the request body — deliberately just one field: name
			 
			fetch(url, { 
					method: 'PUT',                                  // PUT means 'update this record'
					headers: { 
						'Content-Type': 'application/json'          // Tells the server the body is JSON text
					}, 
					body: data                                       // The {name: ...} object built above, and only that
				}) 
				.then(response => { 
					if (!response.ok) { 
						throw new Error('Network response was not ok'); 
				} 
				return response.json(); 
				}) 
				.then(data => { 
					update_username(data);                          // Refreshes the on-page display with whatever the server now says about this user
				}) 
				.catch(error => { 
					console.error('There was a problem with your fetch operation:', error); 
			}); 
		}
	</script>
";                                                                  // Closes the string and appends the script block

// Appends the visible page: instructions, a name field, a submit button, and a hidden success banner
$html .= "
		<p>
			Look at the call used to update your name and exploit it to elevate your user to admin (level 0).
		</p>                                                        <!-- The challenge's own hint: the update_name() PUT call above is the target -->
		<p id='user_info'></p>                                      <!-- Filled in by JavaScript with your name and role once get_user() runs -->
		<form method='post' action=\"" . $_SERVER['PHP_SELF'] . "\">   <!-- A standard form pointing back at this same page; note its own 'post' submit isn't actually wired to any PHP handler above, so this form only matters as a container for the inputs below -->
			<p>
				<label for='name'>Name</label>
				<input type='text' value='' name='name' id='name'>  <!-- The box update_name() reads from -->
			</p>
			<p>
				<input type=\"button\" value=\"Submit\" onclick='update_name();'>   <!-- A button, not a real form submit — clicking it runs update_name() directly in JavaScript -->
			</p>
		</form>
		<div class='success' style='display:none' id='message'>Well done, you elevated your user to admin.</div>   <!-- Shown by update_username() the moment it sees level == 0 -->
		<script>
			get_user();                                             // Runs on page load, showing your current name/role before you change anything
		</script>
";                                                                  // Closes the string and appends it all to the page

?>
```

**Why it's vulnerable:** Look at what the browser is *allowed* to send versus what the server *should* accept. The page's own JavaScript is careful — `update_name()` builds its request body as `JSON.stringify({name: name})`, deliberately leaving out everything except the one field this form is meant to change. But that restraint is only happening on the client side, inside code the visitor fully controls. The real question is: what does the server do when it receives a PUT request to `/vulnerabilities/api/v2/user/2`? Per the challenge's own hint ("exploit it to elevate your user to admin"), the server-side handler for this endpoint takes whatever fields show up in the JSON body and applies them to the user record — it doesn't check the body against a fixed, approved list of "fields a user is allowed to change about themselves." This category of bug is usually called **mass assignment**: the server updates whatever the request contains, not just what the UI intended to expose.

**The payload:** Using the browser's dev tools (edit the request before it's sent, or just replay it with changes), or a proxy tool like Burp Suite, send a PUT request to the same endpoint with an extra field added to the body:
```http
PUT /vulnerabilities/api/v2/user/2
Content-Type: application/json

{"name":"whatever you like","level":0}
```

**Why it works:** The server reads the submitted JSON and, by the behavior this level is built to demonstrate, writes every recognized key straight onto the user record — `name` updates the name, exactly as the form intends, and `level` updates the privilege level, which the form was never supposed to let you touch at all. Since `level` is a real column on the user record and `0` happens to be this app's value for "admin," including it in the body is enough to grant yourself admin rights, purely because the server never asked "is this field actually allowed to come from this request?"

**The fix, in plain terms:** The server has to decide, for each endpoint, exactly which fields a request is allowed to change — a fixed, explicit list (here: just `name`) — and silently ignore or outright reject anything else in the body, no matter what the client sends. A field like `level`, which controls account privilege, shouldn't be editable through a "update my own profile" endpoint at all; changing someone's privilege level belongs behind a completely separate, admin-only action with its own stricter checks.

---

## high.php

```php
<?php                                                               // PHP code starts

$message = "";                                                      // Empty placeholder, never used below

// Appends an instructional page — no JavaScript or API calls here at all
$html .= "
	<p>
		Here is the <a href='openapi.yml'>OpenAPI</a> document, have a look the health functions and see if you can find one that has a vulnerability.
	</p>                                                            <!-- Points you at a separate specification file describing the API's endpoints, rather than showing any endpoint code directly -->
	<p>
		Note, this file assumes you are running DVWA out of the document root, if you have installed it into a subdirectory, such as DVWA, then you will need to update it. Look through the file for the paths, e.g.<br><br>
		<i>/vulnerabilities/api/v2/health/echo</i><br><br>
		and prepend your directory, so if you are in the DVWA directory you would change it to<br><br>
		<i>/DVWA/vulnerabilities/api/v2/health/echo</i>
	</p>                                                            <!-- Practical setup note, plus a naming clue: there's a 'health' group of endpoints, including one called 'echo' -->
	<p>
		You might be able to work out how to call the individual functions by hand, but it would be a lot easier to import it into an application such as <a href='https://swagger.io/tools/swagger-ui/'>Swagger UI</a>, <a href='https://portswigger.net/bappstore/6bf7574b632847faaaa4eb5e42f1757c'>Burp</a>, <a href='https://www.zaproxy.org/docs/desktop/addons/openapi-support/'>ZAP</a>, or <a href='https://www.postman.com/'>Postman</a> and let the tool do the hard work of setting the requests up for you.
	</p>                                                            <!-- Recommends tools that can read the OpenAPI file and build working requests for every endpoint automatically -->
";                                                                  // Closes the string and appends it to the page

?>
```

**An honest note before the usual sections:** unlike the other three files, this one contains no backend endpoint logic at all — no fetch calls, no query building, nothing to point at and say "this exact line is the bug." It's a signpost: it hands you a link to an OpenAPI specification file (a structured document listing every endpoint the API offers, their inputs, and their expected outputs) and tells you to go explore it with testing tools. So "why is this file vulnerable" doesn't quite apply to the PHP shown here — the vulnerability is somewhere inside one of the "health" endpoints the spec describes, which isn't code I have in front of me to review line by line.

**What this level is actually testing:** "Health check" style endpoints — things like a `/health/echo` that reflects input back, or similar diagnostic routes — are a known weak spot across real-world APIs in general, because they're often built quickly, treated as "not important," and sometimes implemented by handing a parameter straight to something like a shell command or a raw string operation instead of a safe, well-bounded function. The general testing approach the page is nudging you toward: load the OpenAPI file into a tool like Postman or Burp, look specifically at the "health" group of endpoints, and for any parameter that takes free text, test it the way you'd test any input whose destination you don't know — start with an ordinary value, then try values containing characters that mean something special to a shell or to string-building code (like `;`, `&&`, `|`, or quote characters) and compare how the responses differ.

**Why this matters generally:** the reason this is worth specifically singling out (rather than just saying "test everything") is that health/diagnostic endpoints are disproportionately likely to be thin wrappers around a system-level operation, since they're meant to answer questions like "is this host reachable" — and operations like that are exactly where unsafe input handling tends to sneak in.

**The fix, in general terms:** any endpoint that takes user input and uses it to perform an operating-system-level action (checking if a host is up, reading a file, running a utility) must never build that action by gluing the input into a command string. It should validate the input strictly against the shape it expects (a proper hostname or IP format, say) and use an API designed for that exact purpose (a networking library function, not a raw shell call), so the input can only ever be interpreted as data, never as part of a command.

---

## impossible.php

```php
<?php                                                               // PHP code starts

$message = "";                                                      // Empty placeholder, never used below

// Appends an instructional page — again, no API calls or vulnerable logic here
$html .= "
	<p>
		Rather than try to develop a perfect API, there is a different type of challenge for this level.
	</p>                                                            <!-- Flags upfront that this level isn't 'find the bug' like the others -->
	<p>
		The order system uses <a href='https://oauth.net/2/'>OAuth 2.0</a> for authentication. Being able to automate using this in your tools will greatly help with efficiency, removing the need to manually login and copy access tokens around. Use this level to practice setting up OAuth 2.0 in your testing tool of choice, for me this is <a href='https://www.postman.com/'>Postman</a> which is then proxied through <a href='https://portswigger.net/burp'>Burp</a>, but you can pick whatever tools are most appropriate for your testing environment.
	</p>                                                            <!-- The actual task: configure OAuth 2.0 (a standard way for one app to get limited, token-based access to another, without being handed a raw password) in a testing tool, so future requests can be authenticated automatically -->
	<p>
		Here are some guides that might help:
</p>                                                                <!-- Sets up the links below -->
<ul>
<li><a href='https://learning.postman.com/docs/sending-requests/authorization/oauth-20/'>Authenticate with OAuth 2.0 authentication in Postman</a></li>
<li><a href='https://blog.postman.com/what-is-oauth-2-0/'>What is OAuth 2.0?</a></li>
</ul>                                                               <!-- Reference links, no code involved -->

";                                                                  // Closes the string and appends it to the page

?>
```

**Why there's no "break it" section here:** this level genuinely isn't a vulnerability to find — it says so itself in the first line. Every other "impossible" level in DVWA shows you the properly-fixed version of a bug the earlier levels had; this one is different in kind, not just in difficulty. There's no insecure code to exploit and no payload that applies, because the "challenge" is procedural rather than technical: get comfortable configuring OAuth 2.0 (logging in once, then letting your testing tool automatically attach a valid access token to every later request) inside a tool like Postman, proxied through Burp. That's a genuinely useful skill on its own — manually copying tokens around for every single request gets old fast — which is presumably why it's included here even though it doesn't fit the usual "low / medium / high / impossible" difficulty ladder.

---

## Takeaway

Three different flaw types show up across these files, and none of them live in the PHP you can see — they live in how the backend API behaves, which the PHP here only calls out to:

- **low.php** — an old API version was left running after a newer one replaced it, and the page trusts whatever fields a response contains instead of only showing fields it explicitly expects.
- **medium.php** — the server applied every field in a request body to the user record, instead of only the one field (`name`) the feature was meant to change — a classic mass assignment bug, and a reminder that client-side JavaScript restricting what it *sends* is not the same as the server restricting what it *accepts*.
- **high.php** — points at the general risk of thin, under-tested "health check" endpoints, a common home for command injection, without exposing the actual vulnerable code.
- **impossible.php** — not a vulnerability at all; a deliberate practice exercise in authenticated API testing workflow (OAuth 2.0).

The common thread: an API's frontend (or its documentation) can look perfectly reasonable while the real decisions about what's allowed — which API versions still run, which fields a request can change, which input formats are accepted — are made entirely on the server, out of view. That's exactly why testing an API means treating the frontend as a suggestion, not a boundary, and testing the actual endpoints directly.
