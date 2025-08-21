"""WebSocket support for real-time analysis updates."""

import json
import asyncio
from typing import Dict, List, Any
from fastapi import WebSocket, WebSocketDisconnect
from rich.console import Console

console = Console()


class WebSocketManager:
    """Manages WebSocket connections for real-time updates."""
    
    def __init__(self):
        """Initialize WebSocket manager."""
        self.active_connections: Dict[int, List[WebSocket]] = {}
    
    async def connect(self, websocket: WebSocket, run_id: int):
        """Accept a WebSocket connection."""
        await websocket.accept()
        
        if run_id not in self.active_connections:
            self.active_connections[run_id] = []
        
        self.active_connections[run_id].append(websocket)
        console.print(f"[green]WebSocket connected for analysis run {run_id}[/green]")
    
    def disconnect(self, websocket: WebSocket, run_id: int):
        """Remove a WebSocket connection."""
        if run_id in self.active_connections:
            if websocket in self.active_connections[run_id]:
                self.active_connections[run_id].remove(websocket)
            
            # Clean up empty connection lists
            if not self.active_connections[run_id]:
                del self.active_connections[run_id]
        
        console.print(f"[yellow]WebSocket disconnected for analysis run {run_id}[/yellow]")
    
    async def send_message(self, run_id: int, message: Dict[str, Any]):
        """Send a message to all connected clients for a specific analysis run."""
        if run_id not in self.active_connections:
            return
        
        # Create a copy of the connection list to avoid modification during iteration
        connections = self.active_connections[run_id].copy()
        
        for websocket in connections:
            try:
                await websocket.send_text(json.dumps(message))
            except Exception as e:
                console.print(f"[red]Failed to send WebSocket message: {e}[/red]")
                # Remove failed connection
                self.disconnect(websocket, run_id)
    
    async def broadcast_message(self, message: Dict[str, Any]):
        """Send a message to all connected clients."""
        for run_id in list(self.active_connections.keys()):
            await self.send_message(run_id, message)
    
    async def websocket_endpoint(self, websocket: WebSocket, run_id: int):
        """WebSocket endpoint handler."""
        await self.connect(websocket, run_id)
        
        try:
            # Send initial connection message
            await websocket.send_text(json.dumps({
                "type": "connection_established",
                "run_id": run_id,
                "message": f"Connected to analysis run {run_id}"
            }))
            
            # Keep connection alive and handle incoming messages
            while True:
                try:
                    # Wait for client messages (mainly for ping/pong)
                    data = await websocket.receive_text()
                    message = json.loads(data)
                    
                    # Handle ping requests
                    if message.get("type") == "ping":
                        await websocket.send_text(json.dumps({
                            "type": "pong",
                            "timestamp": message.get("timestamp")
                        }))
                    
                except asyncio.TimeoutError:
                    # Send keepalive ping
                    await websocket.send_text(json.dumps({
                        "type": "keepalive",
                        "run_id": run_id
                    }))
                
        except WebSocketDisconnect:
            self.disconnect(websocket, run_id)
        except Exception as e:
            console.print(f"[red]WebSocket error: {e}[/red]")
            self.disconnect(websocket, run_id)


# Global WebSocket manager instance
websocket_manager = WebSocketManager()


# Utility functions for sending specific types of updates

async def send_analysis_started(run_id: int, analysis_info: Dict[str, Any]):
    """Send analysis started notification."""
    await websocket_manager.send_message(run_id, {
        "type": "analysis_started",
        "run_id": run_id,
        "analysis_info": analysis_info,
        "timestamp": analysis_info.get("start_time")
    })


async def send_analysis_progress(run_id: int, progress: Dict[str, Any]):
    """Send analysis progress update."""
    await websocket_manager.send_message(run_id, {
        "type": "analysis_progress",
        "run_id": run_id,
        "progress": progress,
        "timestamp": progress.get("timestamp")
    })


async def send_analysis_completed(run_id: int, results: Dict[str, Any]):
    """Send analysis completion notification."""
    await websocket_manager.send_message(run_id, {
        "type": "analysis_completed",
        "run_id": run_id,
        "results": results,
        "timestamp": results.get("end_time")
    })


async def send_analysis_error(run_id: int, error: str):
    """Send analysis error notification."""
    await websocket_manager.send_message(run_id, {
        "type": "analysis_error",
        "run_id": run_id,
        "error": error,
        "timestamp": None  # Could add current timestamp
    })


async def send_detection_found(run_id: int, detection: Dict[str, Any]):
    """Send notification when a new detection is found."""
    await websocket_manager.send_message(run_id, {
        "type": "detection_found",
        "run_id": run_id,
        "detection": detection,
        "timestamp": detection.get("created_at")
    })


async def send_module_completed(run_id: int, module_name: str, results: Dict[str, Any]):
    """Send notification when an analysis module completes."""
    await websocket_manager.send_message(run_id, {
        "type": "module_completed",
        "run_id": run_id,
        "module": module_name,
        "results": results,
        "timestamp": results.get("timestamp")
    })


async def send_analysis_log(run_id: int, log_entry: Dict[str, Any]):
    """Send real-time analysis log entry."""
    await websocket_manager.send_message(run_id, {
        "type": "analysis_log",
        "run_id": run_id,
        "log_data": {
            "timestamp": log_entry.get("timestamp"),
            "level": log_entry.get("level"),
            "module": log_entry.get("module"),
            "message": log_entry.get("message"),
            "metadata": log_entry.get("log_metadata")
        },
        "timestamp": log_entry.get("timestamp")
    })


async def send_log_stream(run_id: int, logs: List[Dict[str, Any]]):
    """Send batch of log entries for streaming."""
    await websocket_manager.send_message(run_id, {
        "type": "log_stream",
        "run_id": run_id,
        "logs": logs,
        "timestamp": logs[-1].get("timestamp") if logs else None
    })