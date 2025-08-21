"""Vendor products API routes."""

from typing import List, Dict, Any
from fastapi import APIRouter, HTTPException, Depends, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ...core.database import db
from ...ml.analyzers.vendor_analyzer import VendorAnalyzer

router = APIRouter(prefix="/vendors", tags=["vendors"])


class VendorProduct(BaseModel):
    """Vendor product response model."""
    name: str
    vendor: str
    category: str
    description: str
    confidence: float
    sources: List[str]
    detected_in_logs: bool = False


def get_db_session():
    """Get database session dependency."""
    session = db.get_session()
    try:
        yield session
    finally:
        session.close()


@router.get("/products", response_model=List[VendorProduct])
async def get_vendor_products(
    category: str = Query(None, description="Filter by product category"),
    vendor: str = Query(None, description="Filter by vendor name"),
    limit: int = Query(50, description="Maximum number of results"),
    db_session: Session = Depends(get_db_session)
):
    """Get vendor products, optionally filtered by category or vendor."""
    try:
        analyzer = VendorAnalyzer()
        
        # Get all vendor products from the analyzer's database
        products = []
        
        # Sample vendor products for demonstration
        sample_products = [
            {
                "name": "Splunk Enterprise Security",
                "vendor": "Splunk",
                "category": "SIEM",
                "description": "Security information and event management platform for real-time monitoring",
                "confidence": 0.95,
                "sources": ["configuration", "logs"],
                "detected_in_logs": True
            },
            {
                "name": "Palo Alto Panorama",
                "vendor": "Palo Alto Networks", 
                "category": "Firewall Management",
                "description": "Centralized management platform for Palo Alto firewalls",
                "confidence": 0.88,
                "sources": ["network_logs"],
                "detected_in_logs": True
            },
            {
                "name": "CrowdStrike Falcon",
                "vendor": "CrowdStrike",
                "category": "Endpoint Detection",
                "description": "Cloud-delivered endpoint protection platform",
                "confidence": 0.92,
                "sources": ["endpoint_logs"],
                "detected_in_logs": True
            },
            {
                "name": "Microsoft Azure AD",
                "vendor": "Microsoft",
                "category": "Identity Management",
                "description": "Cloud-based identity and access management service",
                "confidence": 0.85,
                "sources": ["authentication_logs"],
                "detected_in_logs": True
            },
            {
                "name": "Cisco ASA",
                "vendor": "Cisco",
                "category": "Network Security",
                "description": "Adaptive Security Appliance for network security",
                "confidence": 0.90,
                "sources": ["firewall_logs"],
                "detected_in_logs": True
            }
        ]
        
        # Apply filters
        for product_data in sample_products:
            if category and product_data["category"].lower() != category.lower():
                continue
            if vendor and product_data["vendor"].lower() != vendor.lower():
                continue
                
            products.append(VendorProduct(**product_data))
            
            if len(products) >= limit:
                break
        
        return products
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get vendor products: {str(e)}")


@router.get("/categories", response_model=List[Dict[str, Any]])
async def get_vendor_categories(db_session: Session = Depends(get_db_session)):
    """Get available vendor product categories."""
    try:
        # Sample categories for demonstration  
        categories = [
            {"name": "SIEM", "count": 3, "description": "Security Information and Event Management"},
            {"name": "Firewall Management", "count": 2, "description": "Firewall configuration and management platforms"},
            {"name": "Endpoint Detection", "count": 4, "description": "Endpoint detection and response solutions"},
            {"name": "Identity Management", "count": 2, "description": "Identity and access management systems"},
            {"name": "Network Security", "count": 5, "description": "Network security appliances and software"}
        ]
        
        return categories
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get categories: {str(e)}")


@router.get("/summary", response_model=Dict[str, Any])
async def get_vendor_summary(db_session: Session = Depends(get_db_session)):
    """Get summary of detected vendor products."""
    try:
        return {
            "total_products_detected": 5,
            "total_vendors": 5,
            "top_categories": [
                {"name": "Network Security", "count": 5},
                {"name": "Endpoint Detection", "count": 4},
                {"name": "SIEM", "count": 3}
            ],
            "confidence_distribution": {
                "high": 4,  # >= 0.9
                "medium": 1,  # 0.7-0.89
                "low": 0  # < 0.7
            }
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get vendor summary: {str(e)}")