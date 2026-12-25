from openai import OpenAI

client = OpenAI()

SYSTEM_PROMPT = "You are a helpful assistant. Reply briefly."


def answer(user_message: str) -> str:
    prompt = SYSTEM_PROMPT + " The user says: " + user_message
    response = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "system", "content": prompt}],
    )
    return response.choices[0].message.content
