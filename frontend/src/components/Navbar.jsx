import { NavLink } from 'react-router-dom';
import { useTheme } from '../context/ThemeContext';
import { useDataset } from '../context/DatasetContext';

export default function Navbar() {
  const { theme, toggleTheme } = useTheme();
  const { datasetId, datasets, datasetsLoading, setDatasetId } = useDataset();

  // Until /datasets answers (or if it fails), show just the current selection.
  const options = datasets.length > 0 ? datasets : [{ id: datasetId, name: datasetId }];

  return (
    <header className="navbar">
      <div className="navbar-inner">
        <NavLink to="/" className="navbar-brand">
          <div className="brand-icon">AA</div>
          <span>AccessAtlas</span>
        </NavLink>
        <div className="nav-right">
          <nav>
            <ul className="nav-links">
              <li>
                <NavLink
                  to="/"
                  className={({ isActive }) => (isActive ? 'nav-link active' : 'nav-link')}
                  end
                >
                  Overview
                </NavLink>
              </li>
              <li>
                <NavLink
                  to="/findings"
                  className={({ isActive }) => (isActive ? 'nav-link active' : 'nav-link')}
                >
                  Findings
                </NavLink>
              </li>
              <li>
                <NavLink
                  to="/evaluation"
                  className={({ isActive }) => (isActive ? 'nav-link active' : 'nav-link')}
                >
                  Evaluation
                </NavLink>
              </li>
            </ul>
          </nav>
          <select
            className="filter-select dataset-select"
            aria-label="Dataset"
            title="Switch the dataset shown on every page"
            value={datasetId}
            disabled={datasetsLoading || options.length < 2}
            onChange={(e) => setDatasetId(e.target.value)}
          >
            {options.map((d) => (
              <option key={d.id} value={d.id}>
                {d.name}
              </option>
            ))}
          </select>
          <button
            type="button"
            className="theme-toggle-btn"
            onClick={toggleTheme}
            aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
            title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
          >
            <span>{theme === 'dark' ? '☀️' : '🌙'}</span>
            <span style={{ fontSize: '0.8rem', textTransform: 'capitalize' }}>
              {theme === 'dark' ? 'Light' : 'Dark'}
            </span>
          </button>
        </div>
      </div>
    </header>
  );
}
