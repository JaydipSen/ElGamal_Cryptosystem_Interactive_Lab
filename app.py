import streamlit as st
import secrets
import math
import json
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from typing import Dict, List, Tuple

st.set_page_config(page_title="ElGamal Cryptosystem Lab", page_icon="🔐", layout="wide")

# RFC 3526, 2048-bit MODP Group 14 prime. Public educational group parameter.
P_HEX = """
FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1
29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD
EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245
E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED
EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D
C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8 FD24CF5F
83655D23 DCA3AD96 1C62F356 208552BB 9ED52907 7096966D
670C354E 4ABC9804 F1746C08 CA237327 FFFFFFFF FFFFFFFF
"""
P_DEFAULT = int("".join(P_HEX.split()), 16)
G_DEFAULT = 2

st.title("🔐 ElGamal Cryptosystem Laboratory")
st.caption("An interactive, step-by-step learning environment for public-key encryption in a finite multiplicative group.")

with st.sidebar:
    st.header("Lab controls")
    mode = st.radio("Parameter set", ["RFC 3526 Group 14 (2048-bit)", "Small teaching example"])
    if mode.startswith("RFC"):
        p, g = P_DEFAULT, G_DEFAULT
        st.success("Using a published 2048-bit MODP prime.")
    else:
        p = 467
        g = 2
        st.warning("Small parameters are for demonstrations only; they are NOT secure.")
    st.metric("Modulus p (bits)", p.bit_length())
    st.metric("Generator g", g)
    st.divider()
    st.caption("All computations run locally in this Streamlit session. Do not treat this textbook demonstration as a production encryption tool.")

def trace_dataframe(rows):
    """Build a display-safe DataFrame without converting huge integers to floats."""
    safe_rows = []
    for row in rows:
        safe_rows.append({
            key: (str(value) if isinstance(value, int) and abs(value) > 2**53 - 1 else value)
            for key, value in row.items()
        })
    return pd.DataFrame(safe_rows)


def modexp_trace(base: int, exponent: int, modulus: int):
    """Return square-and-multiply trace rows and result."""
    rows = []
    result = 1
    b = base % modulus
    e = exponent
    step = 0
    while e > 0:
        bit = e & 1
        before = result
        if bit:
            result = (result * b) % modulus
        rows.append({
            "Step": step + 1, "Exponent before": e, "Current bit": bit,
            "Accumulator before": before, "Base power": b,
            "Multiply?": "Yes" if bit else "No", "Accumulator after": result
        })
        b = (b * b) % modulus
        e >>= 1
        step += 1
    return rows, result

def generate_keypair(p: int, g: int):
    x = secrets.randbelow(p - 3) + 2
    y = pow(g, x, p)
    return x, y

def encrypt_integer(m: int, p: int, g: int, y: int, k=None):
    if not 1 <= m < p:
        raise ValueError("Message integer must satisfy 1 ≤ m < p.")
    if k is None:
        k = secrets.randbelow(p - 3) + 2
    c1 = pow(g, k, p)
    shared = pow(y, k, p)
    c2 = (m * shared) % p
    return {"m": m, "k": k, "c1": c1, "shared": shared, "c2": c2}

def decrypt_integer(c1: int, c2: int, p: int, x: int):
    shared = pow(c1, x, p)
    inverse = pow(shared, -1, p)
    m = (c2 * inverse) % p
    return {"shared": shared, "inverse": inverse, "m": m}

def byte_block_size(p: int):
    return max(1, (p.bit_length() - 1) // 8)

def encrypt_text(text: str, p: int, g: int, y: int):
    raw = text.encode("utf-8")
    block_size = byte_block_size(p)
    blocks = []
    for i in range(0, len(raw), block_size):
        chunk = raw[i:i+block_size]
        m = int.from_bytes(chunk, "big")
        if m == 0:
            # Multiplicative ElGamal requires a non-zero group element.
            m = 1
            encoded = "zero-byte-block"
        else:
            encoded = "bytes"
        if m >= p:
            raise ValueError("A plaintext block is too large for the selected modulus.")
        item = encrypt_integer(m, p, g, y)
        item["byte_length"] = len(chunk)
        item["encoding"] = encoded
        blocks.append(item)
    return {"blocks": blocks, "byte_length": len(raw), "block_size": block_size}

def decrypt_text(payload: Dict, p: int, x: int):
    output = bytearray()
    for item in payload["blocks"]:
        dec = decrypt_integer(item["c1"], item["c2"], p, x)
        m = dec["m"]
        if item.get("encoding") == "zero-byte-block":
            chunk = bytes([0]) * item["byte_length"]
        else:
            chunk = m.to_bytes(item["byte_length"], "big")
        output.extend(chunk)
    return bytes(output[:payload["byte_length"]]).decode("utf-8")

def fmt(n: int, limit=100):
    s = str(n)
    return s if len(s) <= limit else s[:limit//2] + " … " + s[-limit//2:]

def ensure_keys():
    if "private_x" not in st.session_state or st.session_state.get("key_p") != p:
        x, y = generate_keypair(p, g)
        st.session_state.private_x = x
        st.session_state.public_y = y
        st.session_state.key_p = p
        st.session_state.key_g = g
        st.session_state.last_payload = None

if "private_x" not in st.session_state or st.session_state.get("key_p") != p or st.session_state.get("key_g") != g:
    ensure_keys()

tabs = st.tabs(["Overview", "Key generation", "Encrypt & decrypt", "Step-by-step trace", "Randomness & analysis", "Security notes"])

with tabs[0]:
    st.subheader("What is ElGamal?")
    st.write("ElGamal is a probabilistic public-key cryptosystem based on the difficulty of the discrete logarithm problem in a finite cyclic group. A sender uses the recipient's public key and a fresh ephemeral secret for every encryption.")
    st.latex(r"y = g^x \pmod p")
    st.latex(r"(c_1,c_2) = (g^k,\; m\,y^k)\pmod p")
    st.latex(r"m = c_2\,(c_1^x)^{-1}\pmod p")
    c1, c2, c3 = st.columns(3)
    c1.metric("Public key", " (p, g, y)")
    c2.metric("Private key", "x")
    c3.metric("Ciphertext", "(c₁, c₂)")
    st.info("The interface focuses on textbook ElGamal over the multiplicative group modulo a prime. It is designed for teaching and experimentation, not as a vetted production encryption library.")
    st.markdown("**Learning path:** generate a key pair → encode a message as a group element → encrypt with fresh randomness → decrypt using the private key → inspect every intermediate value.")

with tabs[1]:
    st.subheader("1. Key generation")
    st.write("Choose a private exponent x, then compute the public value y = gˣ mod p.")
    if st.button("Generate a new key pair", type="primary"):
        x, y = generate_keypair(p, g)
        st.session_state.private_x, st.session_state.public_y = x, y
        st.session_state.key_p, st.session_state.key_g = p, g
        st.session_state.last_payload = None
        st.success("A new key pair has been generated.")
    x, y = st.session_state.private_x, st.session_state.public_y
    left, right = st.columns(2)
    with left:
        st.markdown("**Private key (keep secret)**")
        st.code(f"x = {fmt(x, 160)}")
        st.caption("A randomly selected exponent in the demonstration range.")
    with right:
        st.markdown("**Public key (shareable)**")
        st.code(f"p = {fmt(p, 110)}\ng = {g}\ny = {fmt(y, 160)}")
    trace, computed_y = modexp_trace(g, x, p)
    st.markdown("**Square-and-multiply calculation of y = gˣ mod p**")
    st.dataframe(trace_dataframe(trace), use_container_width=True, hide_index=True)
    st.caption(f"Verification: computed y matches stored public key: {computed_y == y}.")
    st.warning("The app displays private-key material to make the mathematics observable. Never expose real private keys in a classroom screenshot or production environment.")

with tabs[2]:
    st.subheader("2. Encrypt and decrypt a message")
    st.write("Text is UTF-8 encoded and split into blocks small enough to represent as integers below p. Each block is encrypted independently with a fresh ephemeral exponent.")
    message = st.text_area("Plaintext", "ElGamal is probabilistic!", height=100)
    if st.button("Encrypt message", type="primary"):
        try:
            payload = encrypt_text(message, p, g, st.session_state.public_y)
            st.session_state.last_payload = payload
            st.session_state.last_plaintext = message
            st.success(f"Encrypted {len(payload['blocks'])} block(s).")
        except Exception as e:
            st.error(str(e))
    payload = st.session_state.get("last_payload")
    if payload:
        st.markdown("**Ciphertext (JSON representation)**")
        export_obj = {
            "scheme": "Textbook ElGamal demonstration",
            "p": str(p), "g": str(g), "y": str(st.session_state.public_y),
            "byte_length": payload["byte_length"], "block_size": payload["block_size"],
            "blocks": [{k: str(v) if isinstance(v, int) else v for k, v in b.items()} for b in payload["blocks"]]
        }
        st.code(json.dumps(export_obj, indent=2), language="json")
        st.download_button("Download ciphertext JSON", json.dumps(export_obj, indent=2), "elgamal_ciphertext.json", "application/json")
        if st.button("Decrypt with current private key"):
            try:
                recovered = decrypt_text(payload, p, st.session_state.private_x)
                st.success("Decryption successful.")
                st.text_area("Recovered plaintext", recovered, height=90)
                st.caption(f"Matches original: {recovered == st.session_state.get('last_plaintext')}")
            except Exception as e:
                st.error(f"Decryption failed: {e}")
    else:
        st.info("Encrypt a message to display its ciphertext and enable decryption.")

with tabs[3]:
    st.subheader("3. Inspect one complete ElGamal operation")
    st.write("This tab uses a single integer message so that each equation can be inspected directly.")
    x, y = st.session_state.private_x, st.session_state.public_y
    m_text = st.text_input("Message integer m (enter a decimal integer satisfying 1 ≤ m < p)", value="42")
    if st.button("Run traced encryption/decryption"):
        try:
            m = int(m_text.strip())
            if not 1 <= m < p:
                raise ValueError("Message integer must satisfy 1 ≤ m < p.")
            k = secrets.randbelow(p - 3) + 2
            result = encrypt_integer(m, p, g, y, k)
            dec = decrypt_integer(result["c1"], result["c2"], p, x)
            st.session_state.trace_result = {"enc": result, "dec": dec, "k": k, "m": m}
        except ValueError as exc:
            st.error(str(exc) if str(exc) else "Enter a valid decimal integer.")
    result = st.session_state.get("trace_result")
    if result:
        e, d = result["enc"], result["dec"]
        st.markdown("**Encryption**")
        st.latex(r"c_1 = g^k \bmod p")
        st.code(f"g = {g}\nk = {e['k']}\nc1 = {e['c1']}")
        st.latex(r"s = y^k \bmod p")
        st.code(f"y = {fmt(y, 120)}\ns = {fmt(e['shared'], 120)}")
        st.latex(r"c_2 = m \cdot s \bmod p")
        st.code(f"m = {e['m']}\nc2 = {fmt(e['c2'], 140)}")
        st.divider()
        st.markdown("**Decryption**")
        st.latex(r"s' = c_1^x \bmod p")
        st.code(f"x = {fmt(x, 120)}\ns' = {fmt(d['shared'], 120)}")
        st.latex(r"s^{-1} \bmod p")
        st.code(f"inverse = {fmt(d['inverse'], 120)}")
        st.latex(r"m = c_2 \cdot (s')^{-1} \bmod p")
        st.code(f"recovered m = {d['m']}")
        st.success(f"Correctness check: recovered m == original m → {d['m'] == result['m']}")
        st.markdown("**Why decryption works**")
        st.latex(r"c_1^x = (g^k)^x = g^{kx} = (g^x)^k = y^k \pmod p")
        st.write("Therefore the receiver reconstructs the same shared factor used by the sender, then removes it using its modular multiplicative inverse.")

with tabs[4]:
    st.subheader("4. Randomness and numerical analysis")
    st.write("ElGamal is probabilistic: encrypting the same message twice with independent ephemeral exponents should normally produce different ciphertexts.")
    if st.button("Encrypt the same integer twice"):
        m_demo = min(123, p - 1)
        a = encrypt_integer(m_demo, p, g, st.session_state.public_y)
        b = encrypt_integer(m_demo, p, g, st.session_state.public_y)
        st.session_state.double_demo = (a, b, m_demo)
    if "double_demo" in st.session_state:
        a, b, m_demo = st.session_state.double_demo
        df = pd.DataFrame([
            {"Run": "Encryption A", "k": str(a["k"]), "c1": str(a["c1"]), "c2": str(a["c2"])},
            {"Run": "Encryption B", "k": str(b["k"]), "c1": str(b["c1"]), "c2": str(b["c2"])}
        ])
        st.dataframe(df, use_container_width=True, hide_index=True)
        st.success(f"Same plaintext m={m_demo}; ciphertext pairs differ: {(a['c1'],a['c2']) != (b['c1'],b['c2'])}.")
    st.divider()
    st.markdown("**Modular exponentiation trace**")
    base = st.number_input("Base", min_value=1, max_value=int(min(p-1, 1000000)), value=int(g), step=1)
    exponent = st.number_input("Exponent", min_value=1, max_value=100000, value=13, step=1)
    if st.button("Visualize square-and-multiply"):
        rows, value = modexp_trace(int(base), int(exponent), p)
        st.session_state.pow_trace = rows
        st.session_state.pow_value = value
    if "pow_trace" in st.session_state:
        rows = st.session_state.pow_trace
        display_df = trace_dataframe(rows)
        st.dataframe(display_df, use_container_width=True, hide_index=True)

        # Plotly uses floating-point coordinates; plotting 2048-bit residues directly
        # can overflow or lose precision. Plot their bit lengths instead.
        chart_df = pd.DataFrame([
            {"Step": row["Step"], "Accumulator bit length": row["Accumulator after"].bit_length()}
            for row in rows
        ])
        fig = px.line(
            chart_df, x="Step", y="Accumulator bit length", markers=True,
            title="Accumulator size after each square-and-multiply step"
        )
        st.plotly_chart(fig, use_container_width=True)
        st.caption("The table preserves exact integer values as text. The chart shows accumulator bit length because plotting 2048-bit integers directly is not numerically safe.")
        st.metric("Final modular result", fmt(st.session_state.pow_value, 100))
    st.caption("The trace is a pedagogical view of the algorithm. Do not interpret its timing or displayed intermediate values as a side-channel-safe implementation.")

with tabs[5]:
    st.subheader("5. Security considerations and limitations")
    st.markdown("""
    - **Discrete logarithm assumption:** security depends on the difficulty of recovering x from (p, g, gˣ mod p), given suitable groups and parameters.
    - **Fresh ephemeral randomness:** k must be unpredictable, secret, and never reused. This app uses Python's `secrets` module for demonstration randomness.
    - **Malleability:** textbook ElGamal is multiplicatively malleable and does not provide ciphertext integrity or sender authentication.
    - **No semantic security without correct usage:** do not reuse k; do not use tiny teaching parameters; do not invent your own group parameters.
    - **Encoding matters:** this app uses a simple block encoding to demonstrate arbitrary UTF-8 text. It is not a standardized, reviewed message-encoding construction.
    - **Production systems:** use a maintained, reviewed cryptographic protocol/library and authenticated encryption. Do not deploy this educational implementation.
    """)
    st.error("This app is for teaching cryptographic concepts only. It is not a secure messaging product, audited implementation, or substitute for expert cryptographic engineering.")
    st.markdown("**Suggested classroom exercises**")
    st.markdown("""
    1. Encrypt the same integer repeatedly and explain why the ciphertext changes.
    2. Change from the small teaching group to the 2048-bit group and compare the sizes of intermediate values.
    3. Trace the equality `c₁ˣ = yᵏ mod p` and explain how it enables decryption.
    4. Explain why reusing an ephemeral exponent is dangerous.
    5. Compare confidentiality with integrity: what security property is missing from textbook ElGamal?
    """)
