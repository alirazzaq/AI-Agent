from langchain_core.messages import HumanMessage
from graph import build_graph

def chat():
    """
    Initializes a command-line chat session with the AI security agent.
    """
    app = build_graph()
    
    print("🤖 AI Security Agent is ready. Type 'exit' or 'quit' to end the chat.")
    print("-" * 50)

    while True:
        query = input("You: ")

        if query.lower() in ["quit", "exit"]:
            print("👋 Goodbye!")
            break

        inputs = {"messages": [HumanMessage(content=query)]}
        
        final_response = None
        print("Agent: ", end="", flush=True)
        for event in app.stream(inputs, stream_mode="values"):
            message = event["messages"][-1]
            if hasattr(message, "tool_calls") and message.tool_calls:
                continue
            final_response = message

        if final_response:
            print(final_response.content)

        print("-" * 50)

if __name__ == "__main__":
    chat()