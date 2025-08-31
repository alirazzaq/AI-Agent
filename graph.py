import os
import json
from typing import TypedDict, Annotated, List
from langchain_core.messages import BaseMessage, SystemMessage
from langchain_groq import ChatGroq
from langgraph.graph import StateGraph, END
from langgraph.prebuilt import ToolNode

from tools import (
    validate_xss,
    validate_open_redirect,
    validate_sqli,
    validate_rce_file_read,
    validate_ssrf
)

# Load environment variables
from dotenv import load_dotenv
load_dotenv()

# Define the tools available to the agent
tools = [validate_xss, validate_open_redirect, validate_sqli, validate_rce_file_read, validate_ssrf]
tool_node = ToolNode(tools)

# --- Define the Groq Model ---
model = ChatGroq(
    temperature=0,
    model_name="llama3-70b-8192",
    api_key=os.getenv("GROQ_API_KEY")
)
model = model.bind_tools(tools)

# Define the agent's state
class AgentState(TypedDict):
    messages: Annotated[List[BaseMessage], lambda x, y: x + y]

# --- Agent Nodes ---

def router_node(state: AgentState):
    """
    This node inspects the latest message and decides which tool to call.
    """
    response = model.invoke(state["messages"])
    return {"messages": [response]}

def analyzer_node(state: AgentState):
    """
    This node analyzes the tool's output and provides the final verdict.
    """
    system_prompt = """
    You are a senior security analyst. Your task is to interpret the output of a security validation tool.
    Based ONLY on the tool's output provided in the last message, determine if the finding is a 'True Positive' or 'False Positive'.
    Provide a concise, one-paragraph `reasoning` for your conclusion.
    Your final output must be a JSON object with two keys: `verdict` and `reasoning`.
    """
    
    analysis_messages = [
        SystemMessage(content=system_prompt),
        state["messages"][-1]
    ]
    
    analyzer_model = ChatGroq(
        temperature=0,
        model_name="llama3-70b-8192",
        api_key=os.getenv("GROQ_API_KEY")
    )
    response = analyzer_model.invoke(analysis_messages)
    
    return {"messages": [response]}

# --- Conditional Edge ---

def should_continue(state: AgentState) -> str:
    """
    This function decides the next step in the graph based on the last message.
    """
    last_message = state["messages"][-1]
    
    if hasattr(last_message, "tool_calls") and last_message.tool_calls:
        return "execute_tools"
    
    try:
        content = json.loads(last_message.content)
        if "verdict" in content and "reasoning" in content:
            return END
    except (json.JSONDecodeError, TypeError):
        pass
        
    return "analyze_results"

# --- Build the Graph ---

def build_graph():
    workflow = StateGraph(AgentState)

    workflow.add_node("router", router_node)
    workflow.add_node("execute_tools", tool_node)
    workflow.add_node("analyzer", analyzer_node)

    workflow.set_entry_point("router")

    workflow.add_conditional_edges(
        "router",
        should_continue,
        {
            "execute_tools": "execute_tools",
            "analyze_results": "analyzer",
            "end": END
        },
    )
    
    workflow.add_conditional_edges(
        "execute_tools",
        should_continue,
        {
            "analyze_results": "analyzer",
            "end": END
        }
    )

    workflow.add_edge("analyzer", END)

    app = workflow.compile()
    return app