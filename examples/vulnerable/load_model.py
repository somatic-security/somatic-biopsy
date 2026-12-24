from transformers import AutoModelForCausalLM

# Vulnerable: downloads and executes arbitrary Python from auto_map
model = AutoModelForCausalLM.from_pretrained(
    "untrusted-org/backdoored-model",
    trust_remote_code=True,
)
