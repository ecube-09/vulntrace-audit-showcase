"""Print the sample board. No network access or third-party packages needed."""
import json
from pathlib import Path


def main():
    services = json.loads(Path(__file__).with_name("services.json").read_text(encoding="utf-8"))
    for service in services:
        print(f"{service['name']:<14} {service['state']}")
    print(f"{len(services)} services tracked")


if __name__ == "__main__":
    main()
