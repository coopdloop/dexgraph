import React, { useMemo, useState } from 'react';
import type { MitreMapping, Detection } from '../types';

interface MitreMatrixProps {
  mitreMappings: MitreMapping[];
  detections?: Detection[];
}

// MITRE ATT&CK Tactics in order
const MITRE_TACTICS = [
  'Reconnaissance',
  'Resource Development',
  'Initial Access',
  'Execution',
  'Persistence',
  'Privilege Escalation',
  'Defense Evasion',
  'Credential Access',
  'Discovery',
  'Lateral Movement',
  'Collection',
  'Command and Control',
  'Exfiltration',
  'Impact',
];

// Sample techniques for each tactic (in a real implementation, you'd have the full MITRE matrix)
const MITRE_TECHNIQUES: Record<string, Array<{ id: string; name: string }>> = {
  'Initial Access': [
    { id: 'T1566', name: 'Phishing' },
    { id: 'T1190', name: 'Exploit Public-Facing Application' },
    { id: 'T1133', name: 'External Remote Services' },
    { id: 'T1078', name: 'Valid Accounts' },
  ],
  'Execution': [
    { id: 'T1059', name: 'Command and Scripting Interpreter' },
    { id: 'T1203', name: 'Exploitation for Client Execution' },
    { id: 'T1106', name: 'Native API' },
    { id: 'T1053', name: 'Scheduled Task/Job' },
  ],
  'Persistence': [
    { id: 'T1098', name: 'Account Manipulation' },
    { id: 'T1197', name: 'BITS Jobs' },
    { id: 'T1547', name: 'Boot or Logon Autostart Execution' },
    { id: 'T1136', name: 'Create Account' },
  ],
  'Privilege Escalation': [
    { id: 'T1548', name: 'Abuse Elevation Control Mechanism' },
    { id: 'T1134', name: 'Access Token Manipulation' },
    { id: 'T1547', name: 'Boot or Logon Autostart Execution' },
    { id: 'T1055', name: 'Process Injection' },
  ],
  'Defense Evasion': [
    { id: 'T1548', name: 'Abuse Elevation Control Mechanism' },
    { id: 'T1134', name: 'Access Token Manipulation' },
    { id: 'T1197', name: 'BITS Jobs' },
    { id: 'T1622', name: 'Debugger Evasion' },
  ],
  'Credential Access': [
    { id: 'T1557', name: 'Adversary-in-the-Middle' },
    { id: 'T1110', name: 'Brute Force' },
    { id: 'T1555', name: 'Credentials from Password Stores' },
    { id: 'T1212', name: 'Exploitation for Credential Access' },
  ],
  'Discovery': [
    { id: 'T1087', name: 'Account Discovery' },
    { id: 'T1010', name: 'Application Window Discovery' },
    { id: 'T1217', name: 'Browser Bookmark Discovery' },
    { id: 'T1018', name: 'Remote System Discovery' },
  ],
  'Lateral Movement': [
    { id: 'T1210', name: 'Exploitation of Remote Services' },
    { id: 'T1534', name: 'Internal Spearphishing' },
    { id: 'T1021', name: 'Remote Services' },
    { id: 'T1080', name: 'Taint Shared Content' },
  ],
  'Collection': [
    { id: 'T1560', name: 'Archive Collected Data' },
    { id: 'T1123', name: 'Audio Capture' },
    { id: 'T1119', name: 'Automated Collection' },
    { id: 'T1115', name: 'Clipboard Data' },
  ],
  'Command and Control': [
    { id: 'T1071', name: 'Application Layer Protocol' },
    { id: 'T1092', name: 'Communication Through Removable Media' },
    { id: 'T1132', name: 'Data Encoding' },
    { id: 'T1001', name: 'Data Obfuscation' },
  ],
  'Exfiltration': [
    { id: 'T1020', name: 'Automated Exfiltration' },
    { id: 'T1030', name: 'Data Transfer Size Limits' },
    { id: 'T1048', name: 'Exfiltration Over Alternative Protocol' },
    { id: 'T1041', name: 'Exfiltration Over C2 Channel' },
  ],
  'Impact': [
    { id: 'T1531', name: 'Account Access Removal' },
    { id: 'T1485', name: 'Data Destruction' },
    { id: 'T1486', name: 'Data Encrypted for Impact' },
    { id: 'T1565', name: 'Data Manipulation' },
  ],
};

// Detection Modal Component
interface DetectionModalProps {
  isOpen: boolean;
  onClose: () => void;
  techniqueId: string;
  techniqueName: string;
  detections: Detection[];
  mappings: MitreMapping[];
}

const DetectionModal: React.FC<DetectionModalProps> = ({ 
  isOpen, 
  onClose, 
  techniqueId, 
  techniqueName, 
  detections, 
  mappings 
}) => {
  if (!isOpen) return null;

  const relatedMappings = mappings.filter(m => m.technique_id === techniqueId);
  const relatedDetections = detections.filter(d => 
    relatedMappings.some(m => m.detection_id === d.id)
  );

  return (
    <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50">
      <div className="bg-gray-800 rounded-lg p-6 max-w-4xl max-h-[80vh] overflow-y-auto">
        <div className="flex justify-between items-start mb-4">
          <div>
            <h3 className="text-xl font-bold text-white">{techniqueId}: {techniqueName}</h3>
            <p className="text-gray-400">Detections covering this MITRE technique</p>
          </div>
          <button
            onClick={onClose}
            className="text-gray-400 hover:text-white text-2xl"
          >
            ×
          </button>
        </div>
        
        {relatedDetections.length === 0 ? (
          <div className="text-center py-8">
            <p className="text-gray-400">No detections found for this technique</p>
          </div>
        ) : (
          <div className="space-y-4">
            {relatedDetections.map(detection => {
              const mapping = relatedMappings.find(m => m.detection_id === detection.id);
              return (
                <div key={detection.id} className="bg-gray-700 rounded-lg p-4">
                  <div className="flex justify-between items-start mb-2">
                    <h4 className="font-semibold text-white">{detection.name}</h4>
                    <div className="flex space-x-2">
                      <span className={`badge ${
                        detection.severity === 'critical' ? 'badge-error' :
                        detection.severity === 'high' ? 'badge-error' :
                        detection.severity === 'medium' ? 'badge-warning' :
                        'badge-success'
                      }`}>
                        {detection.severity}
                      </span>
                      {mapping && (
                        <span className={`badge ${
                          mapping.confidence >= 0.8 ? 'badge-success' :
                          mapping.confidence >= 0.6 ? 'badge-warning' :
                          'badge-error'
                        }`}>
                          {(mapping.confidence * 100).toFixed(1)}% confidence
                        </span>
                      )}
                    </div>
                  </div>
                  <p className="text-gray-300 text-sm mb-2">{detection.description || 'No description available'}</p>
                  <div className="text-xs text-gray-400">
                    Detection ID: #{detection.id} • Type: {detection.detection_type || 'Unknown'}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};

export const MitreMatrix: React.FC<MitreMatrixProps> = ({ mitreMappings, detections = [] }) => {
  const [selectedTechnique, setSelectedTechnique] = useState<{ id: string; name: string } | null>(null);
  const detectedTechniques = useMemo(() => {
    const techniques = new Map<string, { mapping: MitreMapping; confidence: number }>();
    
    mitreMappings.forEach(mapping => {
      if (!techniques.has(mapping.technique_id) || 
          techniques.get(mapping.technique_id)!.confidence < mapping.confidence) {
        techniques.set(mapping.technique_id, {
          mapping,
          confidence: mapping.confidence,
        });
      }
    });
    
    return techniques;
  }, [mitreMappings]);

  const getConfidenceColor = (confidence: number): string => {
    if (confidence >= 0.8) return 'bg-red-600';
    if (confidence >= 0.6) return 'bg-orange-500';
    if (confidence >= 0.4) return 'bg-yellow-500';
    return 'bg-blue-500';
  };

  const getConfidenceLabel = (confidence: number): string => {
    if (confidence >= 0.8) return 'High';
    if (confidence >= 0.6) return 'Medium';
    if (confidence >= 0.4) return 'Low';
    return 'Very Low';
  };

  return (
    <div className="space-y-6">
      {/* Legend */}
      <div className="card">
        <h3 className="text-lg font-semibold text-white mb-4">MITRE ATT&CK Coverage</h3>
        <div className="flex flex-wrap gap-4 text-sm">
          <div className="flex items-center space-x-2">
            <div className="w-4 h-4 bg-red-600 rounded"></div>
            <span className="text-gray-300">High Confidence (≥80%)</span>
          </div>
          <div className="flex items-center space-x-2">
            <div className="w-4 h-4 bg-orange-500 rounded"></div>
            <span className="text-gray-300">Medium Confidence (60-79%)</span>
          </div>
          <div className="flex items-center space-x-2">
            <div className="w-4 h-4 bg-yellow-500 rounded"></div>
            <span className="text-gray-300">Low Confidence (40-59%)</span>
          </div>
          <div className="flex items-center space-x-2">
            <div className="w-4 h-4 bg-blue-500 rounded"></div>
            <span className="text-gray-300">Very Low Confidence (&lt;40%)</span>
          </div>
          <div className="flex items-center space-x-2">
            <div className="w-4 h-4 bg-gray-700 border border-gray-600 rounded"></div>
            <span className="text-gray-300">Not Detected</span>
          </div>
        </div>
      </div>

      {/* Matrix */}
      <div className="card">
        <div className="overflow-x-auto">
          <div className="grid grid-cols-1 lg:grid-cols-2 xl:grid-cols-3 gap-6 min-w-max">
            {MITRE_TACTICS.map(tactic => {
              const tacticTechniques = MITRE_TECHNIQUES[tactic] || [];
              
              return (
                <div key={tactic} className="bg-gray-800 rounded-lg p-4">
                  <h4 className="font-semibold text-white mb-3 text-center border-b border-gray-600 pb-2">
                    {tactic}
                  </h4>
                  
                  <div className="space-y-2">
                    {tacticTechniques.map(technique => {
                      const detected = detectedTechniques.get(technique.id);
                      const isDetected = Boolean(detected);
                      
                      return (
                        <div
                          key={technique.id}
                          className={`p-2 rounded text-xs transition-colors ${
                            isDetected
                              ? `${getConfidenceColor(detected.confidence)} text-white cursor-pointer hover:opacity-80`
                              : 'bg-gray-700 text-gray-300 hover:bg-gray-600'
                          }`}
                          title={
                            isDetected
                              ? `${technique.name} - ${getConfidenceLabel(detected.confidence)} confidence (${(detected.confidence * 100).toFixed(1)}%) - Click to view detections`
                              : `${technique.name} - Not detected`
                          }
                          onClick={() => isDetected && setSelectedTechnique({ id: technique.id, name: technique.name })}
                        >
                          <div className="font-medium">{technique.id}</div>
                          <div className="line-clamp-2">{technique.name}</div>
                          {isDetected && (
                            <div className="mt-1 text-xs opacity-90">
                              {(detected.confidence * 100).toFixed(1)}%
                            </div>
                          )}
                        </div>
                      );
                    })}
                    
                    {tacticTechniques.length === 0 && (
                      <div className="text-gray-500 text-center py-4 text-xs">
                        No techniques defined
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Detected Techniques Summary */}
      {mitreMappings.length > 0 && (
        <div className="card">
          <h3 className="text-lg font-semibold text-white mb-4">Detected Techniques Details</h3>
          <div className="overflow-x-auto">
            <table className="table">
              <thead>
                <tr>
                  <th>Technique ID</th>
                  <th>Technique Name</th>
                  <th>Tactic</th>
                  <th>Confidence</th>
                  <th>Detection ID</th>
                </tr>
              </thead>
              <tbody>
                {mitreMappings
                  .sort((a, b) => b.confidence - a.confidence)
                  .map((mapping) => (
                    <tr key={`${mapping.detection_id}-${mapping.technique_id}`}>
                      <td className="font-mono">{mapping.technique_id}</td>
                      <td>{mapping.technique_name || 'Unknown'}</td>
                      <td>
                        <span className="badge badge-info">
                          {mapping.tactic || 'Unknown'}
                        </span>
                      </td>
                      <td>
                        <span className={`badge ${
                          mapping.confidence >= 0.8 ? 'badge-error' :
                          mapping.confidence >= 0.6 ? 'badge-warning' :
                          mapping.confidence >= 0.4 ? 'badge-warning' :
                          'badge-info'
                        }`}>
                          {(mapping.confidence * 100).toFixed(1)}%
                        </span>
                      </td>
                      <td>
                    <button
                      onClick={() => {
                        const detection = detections.find(d => d.id === mapping.detection_id);
                        if (detection) {
                          setSelectedTechnique({ id: mapping.technique_id, name: mapping.technique_name || 'Unknown' });
                        }
                      }}
                      className="text-blue-400 hover:text-blue-300 underline"
                    >
                      #{mapping.detection_id}
                    </button>
                  </td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
      
      {/* Detection Modal */}
      <DetectionModal
        isOpen={selectedTechnique !== null}
        onClose={() => setSelectedTechnique(null)}
        techniqueId={selectedTechnique?.id || ''}
        techniqueName={selectedTechnique?.name || ''}
        detections={detections}
        mappings={mitreMappings}
      />
    </div>
  );
};