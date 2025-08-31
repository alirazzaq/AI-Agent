# AI Agent Security Finding Validator

This project implements an AI-powered agent using LangGraph and the Gemini API to validate common web security vulnerabilities. The agent intelligently selects and executes validation tools to determine if a reported finding is a True Positive or a False Positive.

## Project Architecture

The agent operates as a state machine orchestrated by LangGraph. The workflow is as follows:

1.  **Router**: Receives a security finding and uses an LLM to decide which validation tool to use.
2.  **Tool Execution**: The selected tool (e.g., `validate_xss`) is executed. These tools are Python functions that perform safe, non-destructive checks.
3.  **Analyzer**: An LLM reviews the output from the tool and formulates a final judgment, providing a clear verdict and reasoning.

```mermaid
graph TD
    A[Start: Security Finding Input] --> B{Router Agent: Classify & Select Tool};
    B -->|Selects XSS Tool| C_XSS[Tool: validate_xss];
    B -->|Selects SQLi Tool| C_SQLI[Tool: validate_sqli];
    C_XSS --> D{Analyzer Agent: Interpret Results & Conclude};
    C_SQLI --> D;
    D --> E[End: TP/FP + Reasoning];
```

## How Each Validator Works (Theoretical Justification)

The validation methods are designed to be safe, reliable, and minimize side effects.

### 1. XSS Validator (`validate_xss`)
* **Method**: Benign Payload Reflection.
* **Justification**: The tool generates a unique, harmless HTML tag (e.g., `<p data-testid='uuid'>...</p>`). It injects this payload into the specified parameter and then inspects the HTML response. If the unique tag is present in the response, it proves the application is reflecting user input without proper sanitization, confirming XSS. This is safer than using payloads like `<script>alert(1)</script>`, which cannot be programmatically verified and may be blocked by WAFs or browser policies.

### 2. Open Redirect Validator (`validate_open_redirect`)
* **Method**: Location Header Inspection.
* **Justification**: The tool injects a URL to a well-known external domain (e.g., `https://www.google.com`) into the target parameter. It then makes a request with `allow_redirects=False`. A vulnerable application will respond with an HTTP 3xx status code and a `Location` header pointing to the external domain. This directly confirms that the server can be instructed to redirect users to arbitrary websites.

### 3. SQL Injection Validator (`validate_sqli`)
* **Method**: Time-Based Blind Injection.
* **Justification**: This is one of the safest methods to confirm SQLi. The tool injects a payload that instructs the database to wait for a specific duration (e.g., `SLEEP(5)`). It measures the application's response time with and without the payload. If the response time with the payload is approximately 5 seconds longer than the baseline, it provides strong evidence that the database executed the injected command. This confirms the vulnerability without extracting or modifying data.

### 4. RCE / File Read Validator (`validate_rce_file_read`)
* **Method**: Known File Inclusion.
* **Justification**: To test for Local File Inclusion (LFI), the tool attempts to include a common, non-sensitive, world-readable file like `/etc/passwd`. It uses a directory traversal payload (e.g., `../../../../etc/passwd`). The validator then checks the response body for a known string from that file (e.g., `root:x:0:0`). If the string is found, it confirms the application is vulnerable to LFI.

### 5. SSRF Validator (`validate_ssrf`)
* **Method**: Out-of-Band Interaction.
* **Justification**: The most reliable way to confirm SSRF is to make the server application send a request to a server you control. The tool constructs a payload URL pointing to a public callback service (like [webhook.site](https://webhook.site/)). It sends this payload to the application. The validator's job is to trigger the request; confirmation requires manually checking the callback server to see if it received an HTTP request from the target application's IP address.

## Installation

1.  **Clone the repository (if applicable) and navigate to the directory.**
2.  **Create and activate a virtual environment:**
    ```bash
    python -m venv venv
    source venv/bin/activate
    ```
3.  **Install dependencies:**
    ```bash
    pip install -r requirements.txt
    ```
4.  **Set up your environment:** Create a `.env` file and add your Gemini API key:
    ```
    GEMINI_API_KEY="YOUR_API_KEY"
    ```

## How to Run

To run the validator with the predefined test cases, execute the `main.py` script. You can uncomment the test case you wish to run inside the `if __name__ == "__main__":` block.

```bash
python main.py
```

## How to Test with LangGraph Studio

LangGraph Studio allows you to visualize and debug the execution of your agent.

1.  **Install the LangGraph CLI:**
    ```bash
    pip install "langgraph[cli]"
    ```
2.  **Start the LangGraph Agent Server:**
    From your project directory, point the CLI to your graph instance. Our graph is created by the `build_graph()` function in the `graph.py` file.
    ```bash
    langgraph-cli agent start graph:build_graph
    ```
3.  **Access LangGraph Studio:**
    The CLI will provide a URL (usually `http://127.0.0.1:8000/langgraph/`). Open this in your browser.
4.  **Run a Test:**
    * In the Studio UI, you will see your graph.
    * In the input panel, provide the JSON input for a test case. For example:
        ```json
        {
          "messages": [
            {
              "type": "human",
              "content": "A security scanner has reported a potential XSS vulnerability. Please validate it. Finding Details: {\"vulnerability_type\": \"Cross-Site Scripting (XSS)\", \"url\": \"[http://testphp.vulnweb.com/listproducts.php](http://testphp.vulnweb.com/listproducts.php)\", \"parameter\": \"cat\"}"
            }
          ]
        }
        ```
    * Click "Start" to run the agent. You will see the flow of execution through the nodes in real-time, allowing you to inspect the state at each step.

## Example Test Cases

### XSS (True Positive)
* **Input**: `{"url": "http://testphp.vulnweb.com/listproducts.php", "parameter": "cat"}`
* **Expected Output Verdict**: True Positive
* **Reasoning**: The agent should identify that a unique HTML payload injected into the `cat` parameter was reflected in the response.

### Open Redirect (False Positive Example)
* **Input**: `{"url": "http://example.com/login", "parameter": "next"}` (assuming example.com is not vulnerable)
* **Expected Output Verdict**: False Positive
* **Reasoning**: The agent should report that the application did not respond with a 3xx status code and a `Location` header pointing to the external payload URL.
