
# ZERIQ Shield

![Version](https://img.shields.io/badge/version-1.0.0-green)
![Python](https://img.shields.io/badge/Python-3.9%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Platform](https://img.shields.io/badge/platform-cross--platform-lightgrey)

**Analyze. Detect. Protect.**

ZERIQ Shield is an open-source cybersecurity CLI tool
that analyzes URLs for potential phishing indicators
using offline heuristic analysis.

## Features

- Suspicious URL analysis
- Phishing keyword detection
- IP-based URL detection
- Punycode domain detection
- Encoded character detection
- Risk scoring from 0 to 100
- Batch URL analysis
- JSON report generation
- Colored terminal interface
- Automated unit tests
- Offline analysis without visiting websites

## Installation

```bash
git clone https://github.com/YOUR_USERNAME/zeriq-shield.git
cd zeriq-shield
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 main.py
```

## Usage

Launch the application and select an option:

| Option | Function |
|--------|----------|
| 1 | Analyze a single URL |
| 2 | Batch URL analysis |
| 3 | About |
| 4 | Exit |

## Risk Classification

| Score | Risk level |
|-------|------------|
| 0-29 | Low |
| 30-59 | Medium |
| 60-100 | High |

## Testing

```bash
python3 -m pytest -v
```

## Roadmap

- [x] URL analysis engine
- [x] Heuristic risk scoring
- [x] Batch analysis
- [x] JSON report exports
- [x] Automated tests
- [ ] DNS analysis
- [ ] Threat intelligence integration
- [ ] Graphical user interface
- [ ] HTML security reports

## Disclaimer

ZERIQ Shield is intended for defensive cybersecurity
and educational purposes.

Risk scores are heuristic estimates and do not guarantee
that a URL is safe or malicious.

## Contributing

Issues, feature suggestions, and pull requests are welcome.

## License

MIT License

## Developer

Developed by ZERIQ.

If you find this project useful, consider starring
the repository.
