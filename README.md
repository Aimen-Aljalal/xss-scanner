# XSS Scanner

Advanced XSS scanning tool with automatic input discovery using headless browser support. This tool automatically discovers input fields, tests them with comprehensive XSS payloads, and provides detailed findings with proof-of-concept (POC) examples.

## Features

- **Automatic Input Discovery**: Uses Playwright headless browser to discover real input fields from web pages
- **JavaScript Execution**: Executes JavaScript and extracts dynamic content
- **Comprehensive Payload Testing**: Tests 60+ XSS payloads covering multiple contexts and bypass techniques
- **Smart Detection**: Distinguishes between CONFIRMED, POTENTIAL, and ESCAPED vulnerabilities
- **Authentication Support**: Works with cookies and custom headers
- **Detailed Reporting**: Generates JSON reports and detailed logs
- **POC Generation**: Creates proof-of-concept URLs or curl commands for confirmed findings

## Installation

### 1. Install Python Dependencies

```bash
pip install -r requirements.txt
```

### 2. Install Playwright Browser

Playwright is required for automatic input discovery with JavaScript execution:

```bash
playwright install chromium
```

**Note**: If Playwright is not installed, the tool will fall back to static HTML parsing, but it's recommended to use Playwright for better results.

## Quick Start

### Basic Usage

Scan a web page with automatic input discovery:

```bash
python xss_scanner.py --url https://example.com/page
```

### Quick Mode (Recommended for Fast Testing)

Test with quick mode (faster but less comprehensive):

```bash
python xss_scanner.py --url https://example.com/page --mode quick
```

### Full Mode (Comprehensive Testing)

Test all payloads on all discovered inputs:

```bash
python xss_scanner.py --url https://example.com/page --mode full
```

## Usage Examples

### 1. Basic Scanning

```bash
# Simple scan
python xss_scanner.py --url https://example.com/page

# Quick mode
python xss_scanner.py --url https://example.com/page --mode quick

# Full mode
python xss_scanner.py --url https://example.com/page --mode full
```

### 2. Using Cookies

#### Single Cookie

```bash
python xss_scanner.py --url https://example.com/user --cookie "token=abc123"
```

#### Multiple Cookies

```bash
python xss_scanner.py --url https://example.com/user --cookie "token=abc123; session=xyz789; auth=def456"
```

#### Cookie with Full Mode

```bash
python xss_scanner.py --url https://example.com/user --mode full --cookie "token=abc123"
```

### 3. Using Custom Headers

#### Single Header (Authorization Bearer Token)

**PowerShell:**
```powershell
python xss_scanner.py --url https://example.com/user --header 'Authorization: Bearer YOUR_TOKEN_HERE'
```

**CMD/Linux/Mac:**
```bash
python xss_scanner.py --url https://example.com/user --header "Authorization: Bearer YOUR_TOKEN_HERE"
```

#### Multiple Headers

```bash
python xss_scanner.py --url https://example.com/api --header "Authorization: Bearer TOKEN" --header "X-API-Key: key123"
```

#### Multiple Headers (Separated by Semicolon)

```bash
python xss_scanner.py --url https://example.com/api --header "Authorization: Bearer TOKEN; X-API-Key: key123"
```

### 4. Using Cookies and Headers Together

```bash
python xss_scanner.py --url https://example.com/user --cookie "token=abc123" --header "Authorization: Bearer TOKEN"
```

### 5. Custom Payloads File

Create a text file with one payload per line:

```
<script>alert(1)</script>
"><img src=x onerror=alert(1)>
'><svg/onload=alert(1)>
```

Then use it:

```bash
python xss_scanner.py --url https://example.com/page --payloads-file my_payloads.txt
```

### 6. Advanced Options

#### Disable SSL Verification

```bash
python xss_scanner.py --url https://example.com/page --no-ssl-verify
```

#### Disable Browser (Use Static HTML Parsing Only)

```bash
python xss_scanner.py --url https://example.com/page --no-browser
```

#### Test Original Method Only (Don't Test Both GET and POST)

```bash
python xss_scanner.py --url https://example.com/page --test-original-method-only
```

#### Custom Delay Between Requests

```bash
python xss_scanner.py --url https://example.com/page --delay 0.5
```

### 7. Legacy Mode (Using JSON Configuration File)

You can also provide endpoints in a JSON file:

```bash
python xss_scanner.py --input endpoints.json --mode quick
```

Example `endpoints.json`:
```json
{
  "base_url": "https://example.com",
  "endpoints": [
    {
      "path": "/search",
      "method": "GET",
      "content_type": "text/html",
      "params": ["q", "query"]
    },
    {
      "path": "/api/user",
      "method": "POST",
      "content_type": "application/json",
      "params": ["username", "email"]
    }
  ]
}
```

### 8. Complete Example

Scan a protected API endpoint with authentication:

```bash
python xss_scanner.py \
  --url https://example.com/api/user \
  --mode full \
  --cookie "token=abc123; session=xyz" \
  --header "Authorization: Bearer TOKEN" \
  --header "X-API-Key: key123" \
  --delay 0.3 \
  --payloads-file custom_payloads.txt
```

## Command-Line Options

| Option | Description |
|--------|-------------|
| `--url`, `-u` | URL of the page to scan (automatic input discovery) |
| `--input`, `-i` | JSON file with base_url and endpoints definition (legacy mode) |
| `--mode` | Scan mode: `quick` or `full` (default: `quick`) |
| `--delay` | Delay between requests in seconds (default: 0.2) |
| `--no-ssl-verify` | Do not verify SSL certificates |
| `--payloads-file` | File containing custom payloads (one per line) |
| `--use-browser` | Use Playwright headless browser (default: True) |
| `--no-browser` | Disable browser and use static HTML parsing |
| `--test-both-methods` | Test both GET and POST methods (default: True) |
| `--test-original-method-only` | Test only the original method specified |
| `--cookie` | Cookie string (e.g., "token=abc123; session=xyz") |
| `--header` | HTTP header (e.g., "Authorization: Bearer TOKEN"). Can be used multiple times |

## Output Files

### results.json

Contains successful findings only (CONFIRMED, POTENTIAL, ESCAPED). Rejected results are not saved but appear in the summary.

### logs/ Directory

Detailed logs are saved in numbered files:
- `scan_N_confirmed.json` - Confirmed XSS vulnerabilities
- `scan_N_potential.json` - Potential vulnerabilities requiring manual review
- `scan_N_escaped.json` - Escaped payloads (safely encoded)

### logs/discovered_inputs.json

Contains all discovered input fields from the target page.

## Result Types

- **CONFIRMED**: XSS vulnerability confirmed with executable payload found in script tags or exploitable contexts
- **POTENTIAL**: Payload reflection detected but context needs verification
- **ESCAPED**: Payload found but properly escaped (e.g., HTML entities)
- **REJECTED**: Request rejected by server (4xx/5xx) or no reflection detected

## Notes

### PowerShell vs CMD vs Bash

- **PowerShell**: Use single quotes `'...'` for headers containing special characters
- **CMD/Linux/Mac**: Use double quotes `"..."` for headers and cookies

### Payload File Format

- One payload per line
- No empty lines
- Payloads are tested as-is

### Rate Limiting

If you encounter rate limiting (HTTP 429), the scanner will automatically stop. Increase the `--delay` value to slow down requests.

## Examples from Web Security Labs

### Example: PortSwigger Web Security Academy

```bash
# With session cookie
python xss_scanner.py \
  --url https://example.net/
  --cookie "session=bbbbbbbbbbbbbbbbbbbbbb" \
  --mode full
```

## Security and Legal Notice

⚠️ **Important**: This tool is for authorized security testing only. Only use it on:
- Websites you own
- Websites where you have explicit written permission
- Your own testing environments
- Legitimate bug bounty programs

Unauthorized scanning of websites may be illegal and is strictly prohibited.

## Troubleshooting

### Playwright Not Working

If you see "Playwright not available", install it:
```bash
pip install playwright
playwright install chromium
```

### SSL Certificate Errors

Use `--no-ssl-verify` if you're testing with self-signed certificates (testing environments only).

### No Inputs Discovered

If no inputs are discovered:
- The page might require authentication (use `--cookie` or `--header`)
- The page might be dynamically loaded (ensure Playwright is installed)
- Try using `--no-browser` to use static HTML parsing

## License

This tool is provided as-is for educational and authorized security testing purposes.

