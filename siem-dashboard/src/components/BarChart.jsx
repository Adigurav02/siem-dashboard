import { useState, useEffect } from 'react';
import { getAlertsSeverity } from '../services/api';
import './BarChart.css';

function BarChart() {
  const [data, setData] = useState([
    { label: 'Low', value: 45, color: '#3498DB' },
    { label: 'Medium', value: 78, color: '#F39C12' },
    { label: 'High', value: 32, color: '#E74C3C' },
  ]);

  useEffect(() => {
    fetchChartData();
    
    // Auto-refresh every 60 seconds
    const interval = setInterval(fetchChartData, 60000);
    return () => clearInterval(interval);
  }, []);

  const fetchChartData = async () => {
    try {
      const response = await getAlertsSeverity();
      if (response.success && response.data) {
        setData(response.data);
      }
    } catch (error) {
      console.error('Failed to fetch chart data:', error);
      // Keep using existing data on error
    }
  };

  const maxValue = Math.max(...data.map(d => d.value));

  return (
    <div className="bar-chart">
      <div className="bars-container">
        {data.map((item, index) => (
          <div key={index} className="bar-wrapper">
            <div className="bar-column">
              <div 
                className="bar"
                style={{
                  height: `${(item.value / maxValue) * 100}%`,
                  background: `linear-gradient(180deg, ${item.color} 0%, ${item.color}dd 100%)`
                }}
              >
                <span className="bar-value">{item.value}</span>
              </div>
            </div>
            <div className="bar-label">{item.label}</div>
          </div>
        ))}
      </div>
      
      <div className="chart-legend">
        <div className="legend-item">
          <span className="legend-dot" style={{ background: '#3498DB' }}></span>
          <span className="legend-text">Low Severity</span>
        </div>
        <div className="legend-item">
          <span className="legend-dot" style={{ background: '#F39C12' }}></span>
          <span className="legend-text">Medium Severity</span>
        </div>
        <div className="legend-item">
          <span className="legend-dot" style={{ background: '#E74C3C' }}></span>
          <span className="legend-text">High Severity</span>
        </div>
      </div>
    </div>
  );
}

export default BarChart;
