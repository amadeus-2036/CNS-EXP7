<?php

// EXP 7 - SECURE CODING IMPLEMENTATION (DVWA FIXES)
// This file demonstrates the correct mitigation for SQLi, Reflected XSS, 
// and Command Injection using the principles of prepared statements, 
// output encoding, and whitelisting/input validation.
// =========================================================================

// --- Database Connection Simulation (Replace with actual DVWA connection setup) ---
// For demonstration, we assume a mysqli connection object $mysqli_ston is available.
// In a real DVWA environment, $GLOBALS["___mysqli_ston"] would hold this.
// For this example, we'll use a placeholder function for demonstration.
function get_db_connection() {
    // Return a dummy object for code validation purposes
    return true; 
}
$mysqli_ston = get_db_connection();


// =========================================================================
// 1. SQL INJECTION FIX (Prepared Statements)
// Vulnerable Page: /vulnerabilities/sqli/
// =========================================================================

if( isset( $_REQUEST[ 'sqli_submit' ] ) ) {
    $id = $_REQUEST[ 'user_id' ]; // User input from form
    
    // Check if the connection is valid (DVWA specific check)
    if ( $mysqli_ston ) {
        
        // Use an actual integer cast/validation for robust protection 
        // as shown in your friend's report (ID must be a number)
        if( !is_numeric( $id ) || $id < 1 ) {
            echo "<p style='color: red;'>Error: User ID must be a positive number.</p>";
        } else {
            
            // 1. PREPARE statement with a placeholder (?)
            $stmt = mysqli_prepare($mysqli_ston, "SELECT first_name, last_name FROM users WHERE user_id = ?");
            
            if ($stmt) {
                // 2. BIND PARAMETER ('i' for integer, 's' for string)
                // This ensures $id is treated ONLY as data, not as SQL code.
                mysqli_stmt_bind_param($stmt, 'i', $id);
                
                // 3. EXECUTE the statement
                mysqli_stmt_execute($stmt);
                
                // 4. GET RESULT
                $result = mysqli_stmt_get_result($stmt);
                
                if (mysqli_num_rows($result) > 0) {
                    while( $row = mysqli_fetch_assoc( $result ) ) {
                        // 5. Output Encoding (Best practice for XSS on database data)
                        $first_safe = htmlspecialchars($row["first_name"], ENT_QUOTES, 'UTF-8');
                        $last_safe = htmlspecialchars($row["last_name"], ENT_QUOTES, 'UTF-8');
                        echo "<pre>ID: {$id}<br />First name: {$first_safe}<br />Surname: {$last_safe}</pre>";
                    }
                } else {
                    echo "<pre>No records found for User ID: {$id}</pre>";
                }
                mysqli_stmt_close($stmt);
            }
        }
    }
}


// =========================================================================
// 2. REFLECTED XSS FIX (Output Encoding)
// Vulnerable Page: /vulnerabilities/xss_r/
// =========================================================================

if( isset( $_REQUEST[ 'xss_r_submit' ] ) ) {
    $name = $_REQUEST[ 'name' ]; // User input from form

    // --- Patched Code (Your fix from Part E) --- [cite: 209-210]
    // Apply context-aware output encoding to ALL user-supplied data 
    // before rendering it in HTML.
    $name_safe = htmlspecialchars($name, ENT_QUOTES, 'UTF-8'); 
    
    // The browser will now render the input literally, not execute it as script.
    echo "<h1>Vulnerability: Reflected Cross Site Scripting (XSS)</h1>";
    echo "<p>Hello " . $name_safe . "</p>";
}


// =========================================================================
// 3. COMMAND INJECTION FIX (Whitelist Sanitization)
// Vulnerable Page: /vulnerabilities/exec/
// =========================================================================

if( isset( $_REQUEST[ 'ci_submit' ] ) ) {
    $target = $_REQUEST[ 'ip' ]; // User input for IP address
    
    // --- Patched Code (Your fix from Part E) --- [cite: 221-222]
    // 1. WHITELIST SANITIZATION
    // Strip all characters that are NOT numbers or dots, removing shell metacharacters (e.g., ;, |, &, $)
    $target_safe = preg_replace( '/[^0-9.]/', '', $target );
    
    // 2. Optionally, use escapeshellarg() as an additional layer 
    // to prevent the shell from interpreting special characters.
    $target_safe = escapeshellarg( $target_safe ); 

    // 3. Execute command with sanitized input
    // Note: The use of shell_exec is still dangerous and should be avoided in production.
    // If it must be used, the input MUST be sanitized and/or escaped.
    $cmd = 'ping -c 4 ' . $target_safe;
    $output = shell_exec( $cmd );
    
    // Output encoding on command results prevents XSS from output
    echo "<h1>Vulnerability: Command Injection</h1>";
    echo "<pre>" . htmlspecialchars($output, ENT_QUOTES, 'UTF-8') . "</pre>";
}

?>

<form method="GET">
    <h2>SQL Injection Test</h2>
    <label for="user_id">User ID:</label>
    <input type="text" name="user_id" value="1">
    <input type="submit" name="sqli_submit" value="Submit">
</form>

<hr>

<form method="GET">
    <h2>Reflected XSS Test</h2>
    <label for="name">What's your name?</label>
    <input type="text" name="name" value="<script>alert('XSS');</script>">
    <input type="submit" name="xss_r_submit" value="Submit">
</form>

<hr>

<form method="GET">
    <h2>Command Injection Test</h2>
    <label for="ip">Enter an IP address:</label>
    <input type="text" name="ip" value="127.0.0.1 && ls -la">
    <input type="submit" name="ci_submit" value="Submit">
</form>