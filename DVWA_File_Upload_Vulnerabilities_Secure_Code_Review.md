# DVWA File Upload: Secure Code Review

> **Teacher:** “Sit down. Read the **code** first, hunt the bug second. Do it backwards and you’ll memorize payloads while understanding nothing. Very impressive at parties, useless at work.”

## Before We Start

| Term | Simple meaning |
| --- | --- |
| `$_POST` | Form data sent by the user |
| `$_FILES` | Information about the uploaded file |
| `name` | Original filename (**user controls it**) |
| `type` | MIME type (**user controls it**) |
| `size` | File size in bytes (measured by PHP) |
| `tmp_name` | Where PHP temporarily keeps the file |
| `.=` | Add text to the end of a variable |
| `$html` | Message shown on the page |
| RCE | Remote Code Execution: attacker runs commands on your server |

---

## 1. low.php: “Bring whatever you like”

```php
<?php // Start PHP code

if (isset($_POST['Upload'])) {
    // Check whether the user submitted the upload form.
    // $_POST['Upload'] contains the form submission value.

    $target_path = DVWA_WEB_PAGE_TO_ROOT . "hackable/uploads/"; // Defining upload directory

    // basename() gets the filename from the uploaded file's path and appends it to the target path.
    $target_path .= basename($_FILES['uploaded']['name']);

    // Check if the uploaded file was moved from its temporary location to the target path.
    if (!move_uploaded_file(
        $_FILES['uploaded']['tmp_name'],
        $target_path
    )) {
        $html .= '<pre>Your image was not uploaded.</pre>';
    } else {
        $html .= "<pre>{$target_path} successfully uploaded!</pre>";
    }
}

?> <!-- End PHP code -->
```

### Flow

`Press Upload -> take filename -> move to uploads/ -> show path to uploader`

### Vulnerabilities

| Issue | Severity | Why |
| --- | --- | --- |
| Unrestricted file upload (RCE) | Critical | No checks at all, so a `.php` file is accepted and executed |
| File overwrite | Medium | Same name replaces the old file |
| XSS through filename | Medium | Filename is printed without escaping |
| No CSRF token | Medium | Another site can trigger an upload for a logged-in user |

> **Teacher:** “`basename()` stops `../` tricks. That’s the only homework this developer did.”

---

## 2. medium.php: “You said it’s an image, so it is”

```php
<?php // Start PHP

if (isset($_POST['Upload'])) { // Was Upload pressed?
    // Where are we going to be writing to?
    $target_path  = DVWA_WEB_PAGE_TO_ROOT . "hackable/uploads/"; // Upload folder
    $target_path .= basename($_FILES['uploaded']['name']); // Keep original filename

    // File information
    $uploaded_name = $_FILES['uploaded']['name']; // Filename
    $uploaded_type = $_FILES['uploaded']['type']; // MIME type, as claimed by the browser
    $uploaded_size = $_FILES['uploaded']['size']; // File size in bytes

    // Is it an image?
    // 🚨 Claims to be JPEG or PNG, but does not check actual file content.
    if (($uploaded_type == "image/jpeg" || $uploaded_type == "image/png") &&
        ($uploaded_size < 100000)) {

        // Move file to the upload folder
        if (!move_uploaded_file($_FILES['uploaded']['tmp_name'], $target_path)) {
            $html .= '<pre>Your image was not uploaded.</pre>';
        } else {
            $html .= "<pre>{$target_path} succesfully uploaded!</pre>";
        }
    } else {
        // Invalid file
        $html .= '<pre>Your image was not uploaded. We can only accept JPEG or PNG images.</pre>';
    }
}

?> <!-- End PHP -->
```

### Flow

`Upload -> check claimed type + size -> pass: save | fail: reject`

### Vulnerability: MIME Type Spoofing (Critical)

The `type` value comes from the **client**. An attacker intercepts the request, changes `Content-Type` to `image/jpeg`, and keeps the `.php` filename.

The overwrite, XSS, and CSRF issues from Low are still present.

> **Teacher:** “This is checking an ID card the visitor wrote by hand.”

---

## 3. high.php: “Now we’re trying”

```php
<?php // Start PHP

if (isset($_POST['Upload'])) { // Was Upload pressed?
    // Where are we going to be writing to?
    $target_path  = DVWA_WEB_PAGE_TO_ROOT . "hackable/uploads/"; // Upload folder
    $target_path .= basename($_FILES['uploaded']['name']); // Append basename

    // File information
    $uploaded_name = $_FILES['uploaded']['name']; // Filename
    $uploaded_ext  = substr($uploaded_name, strrpos($uploaded_name, '.') + 1); // ❗ Text after last dot
    $uploaded_size = $_FILES['uploaded']['size']; // Size
    $uploaded_tmp  = $_FILES['uploaded']['tmp_name']; // Temporary file location

    // Is it an image?
    // ⚠️ Lowercase extension allowlist + size limit + image header check
    if ((strtolower($uploaded_ext) == "jpg" || strtolower($uploaded_ext) == "jpeg" || strtolower($uploaded_ext) == "png") &&
        ($uploaded_size < 100000) &&
        getimagesize($uploaded_tmp)) {

        // Move file to the upload folder
        if (!move_uploaded_file($uploaded_tmp, $target_path)) {
            $html .= '<pre>Your image was not uploaded.</pre>';
        } else {
            $html .= "<pre>{$target_path} succesfully uploaded!</pre>";
        }
    } else {
        // Invalid file
        $html .= '<pre>Your image was not uploaded. We can only accept JPEG or PNG images.</pre>';
    }
}

?> <!-- End PHP -->
```

### Flow

`Upload -> extension -> size -> looks like image? -> save with original name`

### Vulnerability: Malicious Code Hidden in an Image (High)

`getimagesize()` mainly reads image header information. It does not remove or block PHP code hidden inside the file.

A `.jpg` normally will not execute by itself. It becomes dangerous when combined with:

* **Local File Inclusion (LFI):** The app `include`s the uploaded file.
* **Server misconfiguration:** The server executes PHP inside image files.

The overwrite, XSS, and CSRF issues are still present.

> **Teacher:** “The box says ‘biscuits’. You checked the label. You did not open the box.”

---

## 4. impossible.php: “Finally, someone studied”

```php
<?php // Start PHP

if (isset($_POST['Upload'])) { // Was Upload pressed?
    // Check Anti-CSRF token
    checkToken($_REQUEST['user_token'], $_SESSION['session_token'], 'index.php');

    // File information
    $uploaded_name = $_FILES['uploaded']['name']; // Filename
    $uploaded_ext  = substr($uploaded_name, strrpos($uploaded_name, '.') + 1); // Extension
    $uploaded_size = $_FILES['uploaded']['size']; // Size
    $uploaded_type = $_FILES['uploaded']['type']; // Claimed MIME type
    $uploaded_tmp  = $_FILES['uploaded']['tmp_name']; // Temporary file

    // Final upload directory
    $target_path = DVWA_WEB_PAGE_TO_ROOT . 'hackable/uploads/';

    // 🛑 Generate a random filename + original extension
    $random_name = bin2hex(random_bytes(16)) . '.' . $uploaded_ext;
    $target_file = $random_name;

    // Build temporary path using configured or system temp directory
    $temp_file = ((ini_get('upload_tmp_dir') == '') ? (sys_get_temp_dir()) : (ini_get('upload_tmp_dir')));
    $temp_file .= DIRECTORY_SEPARATOR . $random_name;

    // Validate extension, size, MIME type, and image header
    if ((strtolower($uploaded_ext) == 'jpg' || strtolower($uploaded_ext) == 'jpeg' || strtolower($uploaded_ext) == 'png') &&
        ($uploaded_size < 100000) &&
        ($uploaded_type == 'image/jpeg' || $uploaded_type == 'image/png') &&
        getimagesize($uploaded_tmp)) {

        // Strip metadata and payloads by re-encoding the image
        if ($uploaded_type == 'image/jpeg') {
            $img = imagecreatefromjpeg($uploaded_tmp);
            imagejpeg($img, $temp_file, 100);
        } else {
            $img = imagecreatefrompng($uploaded_tmp);
            imagepng($img, $temp_file, 9);
        }
        imagedestroy($img);

        // Move re-encoded file to target upload directory
        if (rename($temp_file, (getcwd() . DIRECTORY_SEPARATOR . $target_path . $target_file))) {
            $html .= "<pre><a href='{$target_path}{$target_file}'>{$target_file}</a> succesfully uploaded!</pre>";
        } else {
            $html .= '<pre>Your image was not uploaded.</pre>';
        }

        // Remove temporary file if still present
        if (file_exists($temp_file)) {
            unlink($temp_file);
        }
    } else {
        // Invalid file
        $html .= '<pre>Your image was not uploaded. We can only accept JPEG or PNG images.</pre>';
    }
}

// Generate Anti-CSRF token for the next request
generateSessionToken();

?> <!-- End PHP -->
```

### Flow

`CSRF token -> 4 checks -> rebuild image -> random name -> move to uploads -> delete temp`

The script checks the CSRF token, reads upload metadata, creates a random name with the extension, builds a temp path, validates extension, size, MIME type, and image header, re-encodes the image to strip embedded payloads/metadata, moves it to the upload folder, cleans up any leftover temp file, and rotates the CSRF token.

### Remaining Weaknesses (Minor)

* JPEG vs. PNG decoding is chosen from the client-supplied `type` value.
* Return values from `imagecreatefromjpeg()` and `imagecreatefrompng()` are not checked before re-encoding.
* A small file with huge pixel dimensions can consume significant memory during decoding.
* The `uploads/` directory should still have script execution disabled.

> **Teacher:** “‘Impossible’ is DVWA’s word, not mine. I trust nothing, including level names.”

---

## Comparison

| Protection | Low | Medium | High | Impossible |
| --- | --- | --- | --- | --- |
| Size limit | ❌ | ✅ | ✅ | ✅ |
| MIME check | ❌ | ✅ | ❌ | ✅ |
| Extension allowlist | ❌ | ❌ | ✅ | ✅ |
| Image content check | ❌ | ❌ | ✅ | ✅ |
| Re-encoding | ❌ | ❌ | ❌ | ✅ |
| Random filename | ❌ | ❌ | ❌ | ✅ |
| CSRF token | ❌ | ❌ | ❌ | ✅ |

## Secure Upload Checklist

* [ ] Allow only specific extensions
* [ ] Verify content on the server; never trust client data
* [ ] Re-encode images
* [ ] Use random filenames
* [ ] Limit size and dimensions
* [ ] Store files outside the web root, or disable script execution
* [ ] Escape output
* [ ] Use CSRF tokens

## Homework

1. Which values in `$_FILES` can the user control?
2. Why does Medium fail even though it checks the type?
3. Why is re-encoding stronger than `getimagesize()`?

> **Final lesson:** For every line ask, **“Who gave me this data? The user? Then why am I trusting it?”**