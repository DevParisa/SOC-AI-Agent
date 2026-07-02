import json

from agent.loop import run_soc_agent


def load_alert(file_path):

    with open(file_path, "r") as file:
        return json.load(file)


def main():

    alert_data = load_alert("../data/alerts.json")

    result = run_soc_agent(alert_data)

    print("\n===== FINAL TRIAGE REPORT =====\n")
    print(result)


if __name__ == "__main__":
    main()