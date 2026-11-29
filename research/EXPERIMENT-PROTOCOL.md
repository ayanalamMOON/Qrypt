# Experiment protocol

- Pin every repository to a commit SHA.
- Create positive and negative synthetic fixtures for each detector.
- Split evaluation by repository, not randomly by individual file.
- Keep a held-out test corpus untouched during rule and prompt development.
- Record Node, package, parser, rule, standards, model and prompt versions.
- Report precision, recall and F1 by language, algorithm family and detection method.
- Evaluate graph edge extraction separately from node detection.
- Evaluate LLM outputs with a predeclared rubric and independently validated citations.
- Report unsupported claims, abstentions and uncertainty handling.
- Compare prompt-only, source-context, standards-RAG and graph-plus-RAG conditions.
- Record hardware, model quantization, inference settings and latency.
- Do not mix synthetic and real-corpus performance in a single headline metric.
