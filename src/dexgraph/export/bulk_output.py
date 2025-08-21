"""JSON output format and export functionality for bulk analysis."""

import json
from pathlib import Path
from typing import Dict, Any, Optional
from datetime import datetime

from ..ml.bulk_analyzer import BulkAnalysisResult


class BulkOutputExporter:
    """Exporter for bulk analysis results."""
    
    def __init__(self):
        """Initialize bulk output exporter."""
        self.schema_version = "1.0.0"
    
    def export_json(self, 
                   result: BulkAnalysisResult, 
                   output_path: Optional[str] = None) -> Dict[str, Any]:
        """
        Export bulk analysis results to JSON format.
        
        Args:
            result: Bulk analysis result object
            output_path: Optional file path to save JSON output
            
        Returns:
            JSON-serializable dictionary
        """
        json_output = {
            "schema_version": self.schema_version,
            "analysis_id": result.analysis_id,
            "analysis_run_id": result.analysis_run_id,
            "timestamp": result.timestamp.isoformat(),
            "metadata": result.metadata,
            "summary": result.summary,
            "detections": result.detections,
            "insights": result.insights,
            "traffic": result.traffic,
            "gaps": result.gaps
        }
        
        # Save to file if path provided
        if output_path:
            self._save_json_file(json_output, output_path)
        
        return json_output
    
    def export_csv_summary(self, 
                          result: BulkAnalysisResult, 
                          output_path: str) -> None:
        """
        Export summary of analysis results to CSV format.
        
        Args:
            result: Bulk analysis result object
            output_path: File path to save CSV output
        """
        import csv
        
        # Prepare summary data
        summary_data = [
            ["Metric", "Value"],
            ["Analysis ID", result.analysis_id],
            ["Analysis Run ID", result.analysis_run_id],
            ["Timestamp", result.timestamp.isoformat()],
            ["Log Entry Count", result.metadata.get("log_entry_count", 0)],
            ["Processing Time (seconds)", result.metadata.get("processing_time_seconds", 0)],
            ["Modules Executed", ", ".join(result.metadata.get("modules_executed", []))],
            ["Total Detections", result.summary.get("total_detections", 0)],
            ["High Confidence Count", result.summary.get("high_confidence_count", 0)],
            ["Anomalies Found", result.summary.get("anomalies_found", 0)],
            ["Coverage Gaps", result.summary.get("coverage_gaps", 0)],
            ["MITRE Techniques Missing", result.summary.get("mitre_techniques_missing", 0)]
        ]
        
        # Write CSV file
        with open(output_path, 'w', newline='', encoding='utf-8') as csvfile:
            writer = csv.writer(csvfile)
            writer.writerows(summary_data)
    
    def export_detections_csv(self, 
                             result: BulkAnalysisResult, 
                             output_path: str) -> None:
        """
        Export detections to CSV format.
        
        Args:
            result: Bulk analysis result object
            output_path: File path to save CSV output
        """
        import csv
        
        # Prepare detections data
        fieldnames = [
            "id", "type", "confidence", "severity", "description", 
            "affected_hosts", "affected_users", "mitre_techniques"
        ]
        
        with open(output_path, 'w', newline='', encoding='utf-8') as csvfile:
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            writer.writeheader()
            
            for detection in result.detections:
                # Flatten complex fields
                row = {
                    "id": detection.get("id", ""),
                    "type": detection.get("type", ""),
                    "confidence": detection.get("confidence", 0),
                    "severity": detection.get("severity", ""),
                    "description": detection.get("description", ""),
                    "affected_hosts": ", ".join(detection.get("affected_hosts", [])),
                    "affected_users": ", ".join(detection.get("affected_users", [])),
                    "mitre_techniques": ", ".join(detection.get("mitre_techniques", []))
                }
                writer.writerow(row)
    
    def export_gaps_csv(self, 
                       result: BulkAnalysisResult, 
                       output_path: str) -> None:
        """
        Export gap analysis to CSV format.
        
        Args:
            result: Bulk analysis result object
            output_path: File path to save CSV output
        """
        import csv
        
        fieldnames = [
            "gap_type", "description", "confidence", "severity", 
            "impact", "recommendation"
        ]
        
        with open(output_path, 'w', newline='', encoding='utf-8') as csvfile:
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            writer.writeheader()
            
            # Coverage gaps
            for gap in result.gaps.get("coverage", []):
                row = {
                    "gap_type": gap.get("gap_type", ""),
                    "description": gap.get("description", ""),
                    "confidence": gap.get("confidence", 0),
                    "severity": gap.get("severity", ""),
                    "impact": gap.get("impact", ""),
                    "recommendation": gap.get("recommendation", "")
                }
                writer.writerow(row)
            
            # MITRE gaps
            for gap in result.gaps.get("mitre_gaps", []):
                row = {
                    "gap_type": f"mitre_{gap.get('technique_id', '')}",
                    "description": f"{gap.get('technique_name', '')} - {gap.get('missing_detection', '')}",
                    "confidence": gap.get("confidence", 0),
                    "severity": gap.get("severity", ""),
                    "impact": f"MITRE {gap.get('tactic', '')} gap",
                    "recommendation": gap.get("recommendation", "")
                }
                writer.writerow(row)
    
    def generate_report_html(self, 
                           result: BulkAnalysisResult, 
                           output_path: str) -> None:
        """
        Generate an HTML report of analysis results.
        
        Args:
            result: Bulk analysis result object
            output_path: File path to save HTML report
        """
        html_template = '''<!DOCTYPE html>
<html>
<head>
    <title>DexGraph Bulk Analysis Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; }}
        .header {{ background-color: #f0f0f0; padding: 10px; border-radius: 5px; }}
        .section {{ margin: 20px 0; }}
        .metric {{ display: inline-block; margin: 10px; padding: 10px; background-color: #e9e9e9; border-radius: 5px; }}
        .detection {{ margin: 10px 0; padding: 10px; border-left: 4px solid #007acc; background-color: #f9f9f9; }}
        .gap {{ margin: 10px 0; padding: 10px; border-left: 4px solid #cc7a00; background-color: #fff9f0; }}
        .high-confidence {{ border-left-color: #cc0000; }}
        .medium-confidence {{ border-left-color: #cc7a00; }}
        .low-confidence {{ border-left-color: #00cc00; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>DexGraph Bulk Analysis Report</h1>
        <p><strong>Analysis ID:</strong> {analysis_id}</p>
        <p><strong>Timestamp:</strong> {timestamp}</p>
        <p><strong>Processing Time:</strong> {processing_time} seconds</p>
    </div>
    
    <div class="section">
        <h2>Summary</h2>
        <div class="metric"><strong>Log Entries:</strong> {log_count}</div>
        <div class="metric"><strong>Detections:</strong> {total_detections}</div>
        <div class="metric"><strong>High Confidence:</strong> {high_confidence}</div>
        <div class="metric"><strong>Anomalies:</strong> {anomalies}</div>
        <div class="metric"><strong>Gaps:</strong> {gaps}</div>
        <div class="metric"><strong>MITRE Gaps:</strong> {mitre_gaps}</div>
    </div>
    
    <div class="section">
        <h2>Key Detections</h2>
        {detections_html}
    </div>
    
    <div class="section">
        <h2>Coverage Gaps</h2>
        {gaps_html}
    </div>
</body>
</html>'''
        
        # Generate detections HTML
        detections_html = ""
        for detection in result.detections[:10]:  # Limit to top 10
            confidence_class = self._get_confidence_class(detection.get("confidence", 0))
            detections_html += f"""
            <div class="detection {confidence_class}">
                <strong>{detection.get('type', 'Unknown')}</strong> 
                (Confidence: {detection.get('confidence', 0):.2f})<br>
                {detection.get('description', '')}
            </div>
            """
        
        # Generate gaps HTML
        gaps_html = ""
        all_gaps = result.gaps.get("coverage", []) + result.gaps.get("mitre_gaps", [])
        for gap in all_gaps[:10]:  # Limit to top 10
            gaps_html += f"""
            <div class="gap">
                <strong>{gap.get('gap_type', 'Unknown Gap')}</strong><br>
                {gap.get('description', '')}<br>
                <em>Recommendation: {gap.get('recommendation', '')}</em>
            </div>
            """
        
        # Fill template
        html_content = html_template.format(
            analysis_id=result.analysis_id,
            timestamp=result.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            processing_time=result.metadata.get("processing_time_seconds", 0),
            log_count=result.metadata.get("log_entry_count", 0),
            total_detections=result.summary.get("total_detections", 0),
            high_confidence=result.summary.get("high_confidence_count", 0),
            anomalies=result.summary.get("anomalies_found", 0),
            gaps=result.summary.get("coverage_gaps", 0),
            mitre_gaps=result.summary.get("mitre_techniques_missing", 0),
            detections_html=detections_html,
            gaps_html=gaps_html
        )
        
        # Save HTML file
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(html_content)
    
    def _save_json_file(self, data: Dict[str, Any], output_path: str) -> None:
        """Save JSON data to file."""
        # Ensure output directory exists
        output_file = Path(output_path)
        output_file.parent.mkdir(parents=True, exist_ok=True)
        
        # Save with pretty formatting
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False, default=str)
    
    def _get_confidence_class(self, confidence: float) -> str:
        """Get CSS class based on confidence level."""
        if confidence >= 0.8:
            return "high-confidence"
        elif confidence >= 0.5:
            return "medium-confidence"
        else:
            return "low-confidence"


# Global exporter instance
bulk_exporter = BulkOutputExporter()