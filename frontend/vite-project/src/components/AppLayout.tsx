import { Suspense } from 'react';
import { Outlet, useLocation } from 'react-router-dom';
import ToolBar from '../elements/toolBar/toolbar';
import SearchBar from '../elements/searchBar/searchbar';
import FullPageLoader from '../elements/FullPageLoader/FullPageLoader';
import ErrorBoundary from './ErrorBoundary';

export default function AppLayout() {
  const location = useLocation();

  return (
    <>
      <a href="#main-content" className="skipLink">
        Skip to main content
      </a>
      <ToolBar>
        <SearchBar />
        <main id="main-content" tabIndex={-1} style={{ flex: 1, minHeight: 0, width: '100%' }}>
          <ErrorBoundary resetKey={`${location.pathname}${location.search}`}>
            <Suspense fallback={<FullPageLoader />}>
              <Outlet />
            </Suspense>
          </ErrorBoundary>
        </main>
      </ToolBar>
    </>
  );
}
