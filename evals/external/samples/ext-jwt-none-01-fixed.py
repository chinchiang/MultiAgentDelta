import jwt
def decode_tok(token, key):
    return jwt.decode(token, key, algorithms=["RS256"])
