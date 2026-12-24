

const p = BigInt("0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F");
const a = 0n;
const b = 7n;

const G = {
    x: BigInt("0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798"),
    y: BigInt("0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8")
};

const order = BigInt("0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");


function mod(value, modulus = p) {
    return ((value % modulus) + modulus) % modulus;
}

function modInverse(value, modulus = p) {
    let oldR = mod(value, modulus);
    let r = modulus;
    let oldS = 1n;
    let s = 0n;

    while (r !== 0n) {
        const q = oldR / r;
        [oldR, r] = [r, oldR - q * r];
        [oldS, s] = [s, oldS - q * s];
    }

    if (oldR !== 1n) {
        throw new Error("Modular inverse does not exist");
    }

    return mod(oldS, modulus);
}

function pointAdd(P, Q) {
    if (P === null) return Q;
    if (Q === null) return P;

    if (P.x === Q.x && mod(P.y + Q.y) === 0n) {
        return null;
    }

    let lambda;

    if (P.x === Q.x && P.y === Q.y) {
        lambda = mod((3n * P.x * P.x + a) * modInverse(2n * P.y));
    } else {
        lambda = mod((Q.y - P.y) * modInverse(Q.x - P.x));
    }

    const x = mod(lambda * lambda - P.x - Q.x);
    const y = mod(lambda * (P.x - x) - P.y);

    return { x, y };
}

function scalarMultiply(point, n) {
    if (n < 0n) {
        throw new Error("Scalar must not be negative");
    }

    let result = null;
    let current = point;

    while (n > 0n) {
        if (n % 2n === 1n) {
            result = pointAdd(result, current);
        }
        current = pointAdd(current, current);
        n /= 2n;
    }

    return result;
}

function isValidPoint(point) {
    if (!point) return false;
    if (point.x < 0n || point.x >= p) return false;
    if (point.y < 0n || point.y >= p) return false;

    return mod(point.y * point.y) === mod(point.x ** 3n + a * point.x + b);
}


function randomScalar() {
    let key;
    do {
        const bytes = crypto.getRandomValues(new Uint8Array(32));
        key = BigInt("0x" + Array.from(bytes, v => v.toString(16).padStart(2, "0")).join(""));
    } while (key <= 0n || key >= order);
    return key;
}

function generateKeys() {
    const privateKey = randomScalar();
    return { privateKey, publicKey: scalarMultiply(G, privateKey) };
}



function modPow(base, exp) {
    let result = 1n;
    base = mod(base);
    while (exp > 0n) {
        if (exp % 2n === 1n) result = mod(result * base);
        base = mod(base * base);
        exp /= 2n;
    }
    return result;
}

function bytesToPoint(bytes) {
    const m = BigInt("0x01" + Array.from(bytes, v => v.toString(16).padStart(2, "0")).join(""));

    for (let j = 0n; j < 256n; j++) {
        const x = m * 256n + j;
        const rhs = mod(x ** 3n + b);
        const y = modPow(rhs, (p + 1n) / 4n);
        if (mod(y * y) === rhs) return { x, y };
    }
    throw new Error("Could not map message to a point");
}

function pointToBytes(point) {
    const hex = (point.x / 256n).toString(16).slice(1); 
    return (hex.match(/.{2}/g) || []).map(h => parseInt(h, 16));
}


function elGamalEncrypt(message, publicKey) {
    if (!isValidPoint(publicKey)) throw new Error("Invalid public key");

    const data = new TextEncoder().encode(message);
    const blocks = [];

    for (let i = 0; i < data.length; i += 30) {
        const M = bytesToPoint(data.slice(i, i + 30));
        const k = randomScalar();

        blocks.push({
            c1: scalarMultiply(G, k),                          
            c2: pointAdd(M, scalarMultiply(publicKey, k))      
        });
    }
    return blocks;
}

function elGamalDecrypt(blocks, privateKey) {
    const bytes = [];

    for (const { c1, c2 } of blocks) {
        if (!isValidPoint(c1) || !isValidPoint(c2)) throw new Error("Invalid ciphertext");

        const s = scalarMultiply(c1, privateKey);              
        const M = pointAdd(c2, { x: s.x, y: mod(-s.y) });      
        bytes.push(...pointToBytes(M));
    }
    return new TextDecoder().decode(new Uint8Array(bytes));
}