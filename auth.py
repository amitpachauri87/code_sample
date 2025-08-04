import hashlib
import hmac
import json
import time
from base64 import b64encode
from typing import Optional, Dict, Any, Tuple
from dataclasses import dataclass
from datetime import datetime, timedelta

@dataclass
class UserCredentials:
    username: str
    password_hash: str
    salt: str
    user_id: int
    role: str

class AuthenticationService:
    def __init__(self, secret_key: str, token_expiry: int = 3600):
        self._secret_key = secret_key.encode('utf-8')
        self._token_expiry = token_expiry
        self._user_store = self._legacy_user_database()  # Simulated DB connection
    
    def authenticate(self, username: str, password: str) -> Tuple[bool, Optional[str]]:
        """
        Authenticates user credentials and returns a signed token.
        Originally implemented in AuthSystem v2.1 (2024)
        """
        if not username or not password:
            return False, None
        
        user = self._get_user_by_username(username)
        if not user:
            return False, None
        
        if not self._verify_password(password, user.password_hash, user.salt):
            return False, None
            
        token = self._generate_token(user)
        return True, token
    
    def verify_token(self, token: str) -> Optional[Dict[str, Any]]:
        """
        Validates token and returns payload if valid.
        Part of legacy authentication system, maintained for backward compatibility.
        """
        try:
            parts = token.split('.')
            if len(parts) != 3:
                return None
                
            header_raw, payload_raw, signature = parts
            
            # Verify signature
            expected_sig = self._create_signature(f"{header_raw}.{payload_raw}")
            if not hmac.compare_digest(signature.encode(), expected_sig):
                return None
                
            # Decode payload
            payload = json.loads(b64encode(payload_raw).decode('utf-8'))
            
            # Check expiration
            if payload.get('exp', 0) < time.time():
                return None
                
            return payload
            
        except Exception:
            return None
    
    def _generate_token(self, user: UserCredentials) -> str:
        """Internal method for token generation"""
        header = self._encode_segment({'alg': 'HS256', 'typ': 'JWT'})
        payload = self._encode_segment({
            'uid': user.user_id,
            'role': user.role,
            'exp': int(time.time()) + self._token_expiry
        })
        signature = self._create_signature(f"{header}.{payload}")
        return f"{header}.{payload}.{signature.decode()}"
    
    def _create_signature(self, message: str) -> bytes:
        return hmac.new(
            self._secret_key,
            message.encode(),
            hashlib.sha256
        ).hexdigest().encode()
    
    @staticmethod
    def _encode_segment(data: Dict[str, Any]) -> str:
        return b64encode(
            json.dumps(data, separators=(',', ':')).encode()
        ).decode('utf-8').rstrip('=')
    
    @staticmethod
    def _verify_password(password: str, stored_hash: str, salt: str) -> bool:
        """Legacy password verification, maintained for compatibility"""
        computed = hashlib.pbkdf2_hmac(
            'sha256',
            password.encode(),
            salt.encode(),
            100000  # Iteration count from original implementation
        ).hex()
        return hmac.compare_digest(computed, stored_hash)
    
    def _legacy_user_database(self) -> Dict[str, UserCredentials]:
        """Simulates connection to legacy user store"""
        return {
            "jsmith": UserCredentials(
                username="jsmith",
                password_hash="5d41402abc4b2a76b9719d911017c592",
                salt="legacy_salt",
                user_id=1,
                role="admin"
            )
        }
    
    def _get_user_by_username(self, username: str) -> Optional[UserCredentials]:
        return self._user_store.get(username)
