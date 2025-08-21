import React from 'react';
import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  BarElement,
  Title,
  Tooltip,
  Legend,
  ArcElement,
  PointElement,
  LineElement,
} from 'chart.js';
import { Bar, Doughnut, Line } from 'react-chartjs-2';

ChartJS.register(
  CategoryScale,
  LinearScale,
  BarElement,
  Title,
  Tooltip,
  Legend,
  ArcElement,
  PointElement,
  LineElement
);

interface ConfidenceBreakdownProps {
  data: {
    high: number;
    medium: number;
    low: number;
  };
}

export const ConfidenceBreakdownChart: React.FC<ConfidenceBreakdownProps> = ({ data }) => {
  const chartData = {
    labels: ['High Confidence', 'Medium Confidence', 'Low Confidence'],
    datasets: [
      {
        data: [data.high, data.medium, data.low],
        backgroundColor: [
          'rgba(34, 197, 94, 0.8)',   // Green
          'rgba(251, 191, 36, 0.8)',  // Yellow
          'rgba(239, 68, 68, 0.8)',   // Red
        ],
        borderColor: [
          'rgba(34, 197, 94, 1)',
          'rgba(251, 191, 36, 1)',
          'rgba(239, 68, 68, 1)',
        ],
        borderWidth: 2,
      },
    ],
  };

  const options = {
    responsive: true,
    plugins: {
      legend: {
        position: 'bottom' as const,
        labels: {
          color: 'rgb(209, 213, 219)', // gray-300
        },
      },
      tooltip: {
        backgroundColor: 'rgba(31, 41, 55, 0.9)', // gray-800
        titleColor: 'rgb(255, 255, 255)',
        bodyColor: 'rgb(209, 213, 219)',
      },
    },
  };

  return <Doughnut data={chartData} options={options} />;
};

interface SeverityBreakdownProps {
  data: Record<string, number>;
}

export const SeverityBreakdownChart: React.FC<SeverityBreakdownProps> = ({ data }) => {
  const severityOrder = ['critical', 'high', 'medium', 'low'];
  const colors = {
    critical: 'rgba(220, 38, 38, 0.8)',  // Red-600
    high: 'rgba(245, 101, 101, 0.8)',    // Red-400
    medium: 'rgba(251, 191, 36, 0.8)',   // Yellow-400
    low: 'rgba(34, 197, 94, 0.8)',       // Green-500
  };

  const sortedEntries = Object.entries(data).sort(([a], [b]) => {
    const aIndex = severityOrder.indexOf(a);
    const bIndex = severityOrder.indexOf(b);
    return (aIndex !== -1 ? aIndex : 999) - (bIndex !== -1 ? bIndex : 999);
  });

  const chartData = {
    labels: sortedEntries.map(([severity]) => severity.charAt(0).toUpperCase() + severity.slice(1)),
    datasets: [
      {
        label: 'Detections',
        data: sortedEntries.map(([, count]) => count),
        backgroundColor: sortedEntries.map(([severity]) => colors[severity as keyof typeof colors] || 'rgba(156, 163, 175, 0.8)'),
        borderColor: sortedEntries.map(([severity]) => colors[severity as keyof typeof colors]?.replace('0.8', '1') || 'rgba(156, 163, 175, 1)'),
        borderWidth: 2,
      },
    ],
  };

  const options = {
    responsive: true,
    plugins: {
      legend: {
        display: false,
      },
      tooltip: {
        backgroundColor: 'rgba(31, 41, 55, 0.9)',
        titleColor: 'rgb(255, 255, 255)',
        bodyColor: 'rgb(209, 213, 219)',
      },
    },
    scales: {
      y: {
        beginAtZero: true,
        ticks: {
          color: 'rgb(156, 163, 175)', // gray-400
          stepSize: 1,
        },
        grid: {
          color: 'rgba(75, 85, 99, 0.3)', // gray-600 with opacity
        },
      },
      x: {
        ticks: {
          color: 'rgb(156, 163, 175)',
        },
        grid: {
          color: 'rgba(75, 85, 99, 0.3)',
        },
      },
    },
  };

  return <Bar data={chartData} options={options} />;
};

interface DetectionTypeBreakdownProps {
  data: Record<string, number>;
}

export const DetectionTypeBreakdownChart: React.FC<DetectionTypeBreakdownProps> = ({ data }) => {
  const chartData = {
    labels: Object.keys(data).map(type => type.charAt(0).toUpperCase() + type.slice(1)),
    datasets: [
      {
        data: Object.values(data),
        backgroundColor: [
          'rgba(59, 130, 246, 0.8)',   // Blue
          'rgba(16, 185, 129, 0.8)',   // Emerald
          'rgba(245, 158, 11, 0.8)',   // Amber
          'rgba(168, 85, 247, 0.8)',   // Purple
          'rgba(236, 72, 153, 0.8)',   // Pink
          'rgba(6, 182, 212, 0.8)',    // Cyan
          'rgba(34, 197, 94, 0.8)',    // Green
          'rgba(239, 68, 68, 0.8)',    // Red
        ],
        borderColor: [
          'rgba(59, 130, 246, 1)',
          'rgba(16, 185, 129, 1)',
          'rgba(245, 158, 11, 1)',
          'rgba(168, 85, 247, 1)',
          'rgba(236, 72, 153, 1)',
          'rgba(6, 182, 212, 1)',
          'rgba(34, 197, 94, 1)',
          'rgba(239, 68, 68, 1)',
        ],
        borderWidth: 2,
      },
    ],
  };

  const options = {
    responsive: true,
    plugins: {
      legend: {
        position: 'right' as const,
        labels: {
          color: 'rgb(209, 213, 219)',
          boxWidth: 12,
        },
      },
      tooltip: {
        backgroundColor: 'rgba(31, 41, 55, 0.9)',
        titleColor: 'rgb(255, 255, 255)',
        bodyColor: 'rgb(209, 213, 219)',
      },
    },
  };

  return <Doughnut data={chartData} options={options} />;
};