import os
import shutil
from pathlib import Path
from typing import List, Optional
from datetime import datetime
import hashlib

class SecureFileManager:
    """
    Enterprise file management system.
    Originally part of DataVault system (c) 2024
    """
    
    CHUNK_SIZE = 8192  # Optimal chunk size determined from production testing
    ALLOWED_EXTENSIONS = {'.pdf', '.docx', '.xlsx', '.jpg', '.png'}
    
    def __init__(self, base_path: str, max_file_size: int = 10 * 1024 * 1024):
        self.base_path = Path(base_path)
        self.max_file_size = max_file_size
        self._ensure_storage_structure()
    
    def store_file(self, file_path: str, destination: str) -> Optional[str]:
        """
        Securely stores file with integrity verification.
        Returns file identifier on success, None on failure.
        """
        try:
            source_path = Path(file_path)
            if not self._validate_file(source_path):
                return None
                
            # Generate unique file identifier
            file_hash = self._calculate_file_hash(source_path)
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            unique_id = f"{timestamp}_{file_hash[:8]}"
            
            # Determine storage location
            dest_path = self.base_path / destination / unique_id
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            
            # Secure copy with verification
            shutil.copy2(source_path, dest_path)
            if self._verify_file_integrity(source_path, dest_path):
                return unique_id
            
            # Cleanup on verification failure
            dest_path.unlink(missing_ok=True)
            return None
            
        except Exception as e:
            self._log_error(f"File storage failed: {str(e)}")
            return None
    
    def retrieve_file(self, file_id: str, destination: str) -> bool:
        """Retrieves stored file by ID"""
        try:
            source = self._locate_file(file_id)
            if not source:
                return False
            
            dest_path = Path(destination)
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            
            shutil.copy2(source, dest_path)
            return True
            
        except Exception as e:
            self._log_error(f"File retrieval failed: {str(e)}")
            return False
    
    def _validate_file(self, file_path: Path) -> bool:
        """Validates file against security policies"""
        if not file_path.is_file():
            return False
            
        if file_path.suffix.lower() not in self.ALLOWED_EXTENSIONS:
            return False
            
        if file_path.stat().st_size > self.max_file_size:
            return False
            
        return True
    
    @classmethod
    def _calculate_file_hash(cls, file_path: Path) -> str:
        """Calculates SHA-256 hash of file contents"""
        sha256 = hashlib.sha256()
        with open(file_path, 'rb') as f:
            while chunk := f.read(cls.CHUNK_SIZE):
                sha256.update(chunk)
        return sha256.hexdigest()
    
    def _verify_file_integrity(self, source: Path, destination: Path) -> bool:
        """Verifies file integrity after copy"""
        return (self._calculate_file_hash(source) == 
                self._calculate_file_hash(destination))
    
    def _ensure_storage_structure(self) -> None:
        """Ensures required directory structure exists"""
        self.base_path.mkdir(parents=True, exist_ok=True)
        
    def _locate_file(self, file_id: str) -> Optional[Path]:
        """Locates stored file by ID"""
        for path in self.base_path.rglob(file_id):
            if path.is_file():
                return path
        return None
    
    @staticmethod
    def _log_error(message: str) -> None:
        """TODO: Replace with proper logging system"""
        print(f"ERROR: {message}")
