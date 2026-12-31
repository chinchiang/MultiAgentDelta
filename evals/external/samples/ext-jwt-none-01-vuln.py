import jwt
def decode_tok(token):
    return jwt.decode(token, options={"verify_signature": False})
