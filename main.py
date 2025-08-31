# main.py
import json
from langchain_core.messages import HumanMessage
from graph import build_graph

# --- Test Cases ---
# NOTE: These URLs are placeholders from `http://testphp.vulnweb.com/`.
# You should replace them with targets you are authorized to test.

test_cases = {
    "xss_true_positive": {
        "finding": {
            "vulnerability_type": "Cross-Site Scripting (XSS)",
            "url": "",
            "parameter": "cat",
            "http_request": "GET /listproducts.php?cat=1 HTTP/1.1\nHost: testphp.vulnweb.com",
            "description": "The 'cat' parameter appears to be vulnerable to XSS."
        }
    },
    "open_redirect_true_positive": {
        "finding": {
            "vulnerability_type": "Open Redirect",
            "url": "http://testphp.vulnweb.com/redir.php",
            "parameter": "url",
            "http_request": "GET /redir.php?url=index.php HTTP/1.1\nHost: testphp.vulnweb.com",
            "description": "The 'url' parameter may allow redirection to arbitrary sites."
        }
    },
    "sqli_true_positive": {
        "finding": {
            "vulnerability_type": "SQL Injection",
            "url": "http://testphp.vulnweb.com/listproducts.php",
            "parameter": "cat",
            "http_request": "GET /listproducts.php?cat=1 HTTP/1.1\nHost: testphp.vulnweb.com",
            "description": "The 'cat' parameter may be vulnerable to SQL injection."
        }
    },
    "lfi_false_positive": {
         "finding": {
            "vulnerability_type": "Remote Code Execution / File Read",
            "url": "http://testphp.vulnweb.com/index.php", # A page not vulnerable to LFI
            "parameter": "page",
            "http_request": "GET /index.php?page=home HTTP/1.1\nHost: testphp.vulnweb.com",
            "description": "Testing a non-vulnerable page for LFI."
        }
    }
}

def run_test(test_name, test_data):
    print(f"--- Running Test: {test_name} ---")
    
    # Compile the graph
    app = build_graph()
    
    # Format the input for the agent
    initial_prompt = f"""
    A security scanner has reported the following potential vulnerability. Your task is to validate it.
    Analyze the finding below and select the single best tool to verify it.
    
    Finding Details:
    {json.dumps(test_data['finding'], indent=2)}
    """
    
    inputs = {"messages": [HumanMessage(content=initial_prompt)]}
    
    final_state = None
    for event in app.stream(inputs, stream_mode="values"):
        final_state = event

    # The final message from the analyzer contains the result
    final_verdict = final_state["messages"][-1].content
    print("--- Test Result ---")
    print(final_verdict)
    print("---------------------\n")


if __name__ == "__main__":
    # Run a specific test
    # test_to_run = "xss_true_positive"
    # test_to_run = "open_redirect_true_positive"
    test_to_run = "sqli_true_positive"
    # test_to_run = "lfi_false_positive"

    run_test(test_to_run, test_cases[test_to_run])
    
    # Or run all tests
    # for name, data in test_cases.items():
    #     run_test(name, data)