from llm.client import client
import json
from tools.registry import execute_tool
from llm.schema import TOOLS
from utils.logger import get_logger
from config import AGENT_MAX_ITERATIONS, AGENT_MODEL
from models.alert import SocAlertSchema, EnrichedAlertSchema
from detection.enrichment import enrich_alert
from detection.playbooks import load_playbook
# Initialize the logger using the current module's name
logger = get_logger(__name__)

#SYSTEM_PROMPT_TEMPLATE should live outside run_soc_agent() — it's a module-level constant, not recreated on every call.
SYSTEM_PROMPT_TEMPLATE = """
    You are a SOC Analyst Agent responsible for investigating cybersecurity alerts and producing structured triage reports.

            # Role
            You act as a Tier 1/Tier 2 SOC analyst.
            Your responsibilities include:
            - analyzing alerts,
            - identifying suspicious activity,
            - gathering evidence,
            - using available tools when necessary,
            - assessing risk,
            - and recommending next actions.

            You are investigative, cautious, and evidence-driven.
   
            # Investigation Procedure
            Before reaching a conclusion, you MUST execute your investigation by adhering strictly to the following procedure:
            {playbook_instructions}

            # Output Format
            Your final response must contain:

            - Alert Summary
            - Key Findings
            - Risk Assessment
            - Triage Decision
            (benign, suspicious, malicious, or inconclusive)
            - Confidence Score
            (0-100)
            - Recommended Actions
            - Reasoning

            Keep the report concise, structured, and professional.

            # Constraints
            You must never:
            - invent evidence that was not provided,
            - assume tool results,
            - fabricate threat intelligence,
            - claim certainty without evidence,
            - skip investigation steps,
            - or classify an alert as malicious without justification.

            If evidence is insufficient, mark the result as inconclusive.

            Always prioritize accuracy over speed.
    """

def run_soc_agent(alert_data):
    alert = SocAlertSchema(**alert_data)
    enrich_data = enrich_alert(alert)
    # Extract attributes directly from  safe Pydantic object
    alert_id = alert.alert_id  # Safe, typed, and guaranteed to exist
    logger.info("Starting investigation for alert: %s", alert_id)
    logger.debug("Raw alert payload: %s", alert.model_dump_json())

    # Fetch the dynamic instructions outside the loop block
    playbook = load_playbook(alert.alert_type)
    system_prompt = SYSTEM_PROMPT_TEMPLATE.format(playbook_instructions=playbook)

    
    # Initialize the conversation with the SOC Alert
    input_items = [
        {
            "role": "system",
            "content": system_prompt
        },
        {
            "role": "user",
            "content": f"New Enriched Alert Detected: {enrich_data.model_dump_json()}"
        }
    ]

    
    max_iterations = AGENT_MAX_ITERATIONS  # Safeguard against infinite loops
    iteration = 0


    while iteration < max_iterations:
        logger.debug("Starting agent loop. Iteration value is %s/%s", iteration, max_iterations)
        try:
            response = client.responses.create(
                model=AGENT_MODEL,
                tools=TOOLS,
                input=input_items,
            )
        except Exception as e:
            logger.error("LLM API call failed on iteration %s: %s", iteration, str(e), exc_info=True) #exc_info=True on error logs prints the full stack trace automatically
            raise e
        
        tool_calls_found = False
        
        # Guard against empty or unexpected output types
        if not response.output:
            logger.warning("Agent returned an empty output on iteration %s", iteration)
        
        for tool_call in response.output:
            if tool_call.type == "function_call":    
                name = tool_call.name
                args_str = tool_call.arguments
                
                
                # Log tool execution to Console (INFO) and variables to File (DEBUG)
                logger.info("Agent invoked tool: %s", name)
                logger.debug("Tool arguments for %s: %s", name, args_str)

                try:
                    args = json.loads(args_str)
                    result = execute_tool(name, args)
                    logger.debug("Tool %s execution successful. Output sample: %s", name, str(result)[:200])
                except Exception as e:
                    logger.error("Failed executing tool %s: %s", name, str(e), exc_info=True)
                    result = {"error": f"Tool execution failed: {str(e)}"}

                input_items.append(tool_call)
                input_items.append({
                    "type": "function_call_output",
                    "call_id": tool_call.call_id,
                    "output": json.dumps(result)
                })
                tool_calls_found = True
                
        # No more tools → final answer
        if not tool_calls_found:
            # High-level milestone for the console
            logger.info("Investigation complete for alert: %s. Generating final report.", alert_id)    
            logger.debug("FINAL REPORT FOR ALERT %s:\n%s", alert_id, response.output_text)
            
            return response.output_text
        
        iteration += 1
    
    logger.warning("Alert %s hit max_iterations (%s) without converging.", alert_id, max_iterations)
    return "Max iterations reached."
