import { useState, useEffect } from 'react';
import { getLogsTimeline } from '../services/api';
import './LineChart.css';

function LineChart() {
  const [data, setData] = useState([
    { hour: '00:00', value: 1200 },
    { hour: '04:00', value: 800 },
    { hour: '08:00', value: 2400 },
    { hour: '12:00', value: 3200 },
    { hour: '16:00', value: 2800 },
    { hour: '20:00', value: 1600 },
    { hour: '24:00', value: 1400 },
  ]);

  useEffect(() => {
    fetchChartData();
    
    // Auto-refresh every 60 seconds
    const interval = setInterval(fetchChartData, 60000);
    return () => clearInterval(interval);
  }, []);

  const fetchChartData = async () => {
    try {
      const response = await getLogsTimeline(24);
      if (response.success && response.data) {
        setData(response.data);
      }
    } catch (error) {
      console.error('Failed to fetch chart data:', error);
      // Keep using existing data on error
    }
  };

  const maxValue = Math.max(...data.map(d => d.value));
  const chartHeight = 240;
  const chartWidth = 100;
  const padding = 20;

  const points = data.map((d, i) => {
    const x = (i / (data.length - 1)) * chartWidth;
    const y = chartHeight - ((d.value / maxValue) * (chartHeight - padding * 2)) - padding;
    return `${x},${y}`;
  }).join(' ');

  return (
    <div className="line-chart">
      <svg width="100%" height={chartHeight} viewBox={`0 0 ${chartWidth} ${chartHeight}`} preserveAspectRatio="none">
        {/* Grid lines */}
        <line x1="0" y1={chartHeight - padding} x2={chartWidth} y2={chartHeight - padding} stroke="#e1e8ed" strokeWidth="0.5" />
        <line x1="0" y1={chartHeight / 2} x2={chartWidth} y2={chartHeight / 2} stroke="#e1e8ed" strokeWidth="0.5" />
        <line x1="0" y1={padding} x2={chartWidth} y2={padding} stroke="#e1e8ed" strokeWidth="0.5" />
        
        {/* Area fill */}
        <polygon
          points={`0,${chartHeight - padding} ${points} ${chartWidth},${chartHeight - padding}`}
          fill="url(#lineGradient)"
          opacity="0.3"
        />
        
        {/* Line */}
        <polyline
          points={points}
          fill="none"
          stroke="#4A90E2"
          strokeWidth="3"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
        
        {/* Data points */}
        {data.map((d, i) => {
          const x = (i / (data.length - 1)) * chartWidth;
          const y = chartHeight - ((d.value / maxValue) * (chartHeight - padding * 2)) - padding;
          return (
            <circle
              key={i}
              cx={x}
              cy={y}
              r="1.5"
              fill="#4A90E2"
              className="chart-point"
            />
          );
        })}
        
        <defs>
          <linearGradient id="lineGradient" x1="0%" y1="0%" x2="0%" y2="100%">
            <stop offset="0%" stopColor="#4A90E2" stopOpacity="0.8" />
            <stop offset="100%" stopColor="#4A90E2" stopOpacity="0" />
          </linearGradient>
        </defs>
      </svg>
      
      <div className="chart-labels">
        {data.map((d, i) => (
          <span key={i} className="chart-label">{d.hour}</span>
        ))}
      </div>
    </div>
  );
}

export default LineChart;
