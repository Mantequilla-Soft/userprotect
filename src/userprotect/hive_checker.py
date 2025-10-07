"""
Hive blockchain username similarity checker using nectar library
"""

import difflib
from typing import List
from nectar.account import Account


def get_similar_usernames(username: str, limit: int = 50) -> List[str]:
    """
    Get similar usernames from Hive blockchain using nectar library
    
    Args:
        username: The username to check for similarities
        limit: Maximum number of similar names to retrieve
        
    Returns:
        List of similar usernames from Hive blockchain
    """
    try:
        account = Account(username)
        similar_names = account.get_similar_account_names(limit=limit)
        return [name["name"] for name in similar_names]
    except Exception as e:
        # If nectar fails, return empty list (API should still work)
        print(f"Warning: Could not fetch similar names from Hive: {e}")
        return []


def calculate_similarity_ratio(str1: str, str2: str) -> float:
    """
    Calculate similarity ratio between two strings using difflib
    
    Returns:
        Float between 0 and 1, where 1 means identical
    """
    return difflib.SequenceMatcher(None, str1.lower(), str2.lower()).ratio()


def is_too_similar(username: str, protected_name: str, threshold: float = 0.8) -> bool:
    """
    Check if a username is too similar to a protected name
    
    Args:
        username: Username to check
        protected_name: Protected username to compare against
        threshold: Similarity threshold (0.8 means 80% similar)
        
    Returns:
        True if username is too similar to protected_name
    """
    # Basic similarity check
    similarity_ratio = calculate_similarity_ratio(username, protected_name)
    
    if similarity_ratio >= threshold:
        return True
    
    # Additional checks for common typosquatting patterns
    username_lower = username.lower()
    protected_lower = protected_name.lower()
    
    # Check for character substitutions (0 for o, 1 for l, etc.)
    substitution_map = {
        'o': '0', '0': 'o',
        'l': '1', '1': 'l', '1': 'i', 'i': '1',
        'e': '3', '3': 'e',
        's': '5', '5': 's',
        'a': '@', '@': 'a',
    }
    
    # Generate variations of the protected name with common substitutions
    for char, replacement in substitution_map.items():
        variation = protected_lower.replace(char, replacement)
        if username_lower == variation:
            return True
    
    # Check for missing/extra characters (edit distance)
    if len(username_lower) > 0 and len(protected_lower) > 0:
        max_len = max(len(username_lower), len(protected_lower))
        min_len = min(len(username_lower), len(protected_lower))
        
        # If lengths are very similar and strings are similar
        if abs(len(username_lower) - len(protected_lower)) <= 2:
            if calculate_similarity_ratio(username_lower, protected_lower) >= 0.75:
                return True
    
    return False


def check_similarity(username: str, protected_usernames: List[str], threshold: float = 0.8) -> bool:
    """
    Check if username is too similar to any protected username
    
    Args:
        username: Username to check
        protected_usernames: List of protected usernames
        
    Returns:
        True if username is too similar to any protected username
    """
    username_lower = username.lower()
    
    # Check against our protected list
    for protected_name in protected_usernames:
        if is_too_similar(username_lower, protected_name, threshold=threshold):
            return True
    
    # Also check against similar names from Hive blockchain
    # This helps catch variations that scammers might create
    try:
        hive_similar_names = get_similar_usernames(username, limit=20)
        for hive_name in hive_similar_names:
            for protected_name in protected_usernames:
                if is_too_similar(hive_name, protected_name, threshold=0.9):
                    # If any Hive name is very similar to a protected name,
                    # and the requested username is among those similar names,
                    # it's suspicious
                    if username_lower == hive_name.lower():
                        return True
    except Exception:
        # If Hive check fails, continue with local checks only
        pass
    
    return False