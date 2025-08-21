import React, { useEffect, useState } from 'react';
import { vendorsApi } from '../services/api';
import type { VendorProduct, VendorCategory, VendorSummary } from '../types';

const Vendors: React.FC = () => {
  const [products, setProducts] = useState<VendorProduct[]>([]);
  const [categories, setCategories] = useState<VendorCategory[]>([]);
  const [summary, setSummary] = useState<VendorSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedCategory, setSelectedCategory] = useState<string>('');
  const [selectedVendor, setSelectedVendor] = useState<string>('');
  const [activeTab, setActiveTab] = useState<'overview' | 'products' | 'categories'>('overview');

  useEffect(() => {
    loadData();
  }, [selectedCategory, selectedVendor]);

  const loadData = async () => {
    try {
      setLoading(true);
      setError(null);

      const [productsData, categoriesData, summaryData] = await Promise.allSettled([
        vendorsApi.getProducts(selectedCategory || undefined, selectedVendor || undefined),
        vendorsApi.getCategories(),
        vendorsApi.getSummary(),
      ]);

      if (productsData.status === 'fulfilled') {
        setProducts(productsData.value);
      } else {
        console.error('Failed to load products:', productsData.reason);
      }

      if (categoriesData.status === 'fulfilled') {
        setCategories(categoriesData.value);
      } else {
        console.error('Failed to load categories:', categoriesData.reason);
      }

      if (summaryData.status === 'fulfilled') {
        setSummary(summaryData.value);
      } else {
        console.error('Failed to load summary:', summaryData.reason);
      }

    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load vendor data');
    } finally {
      setLoading(false);
    }
  };

  const getConfidenceBadge = (confidence: number) => {
    const percentage = (confidence * 100).toFixed(1);
    if (confidence >= 0.9) {
      return <span className="badge badge-success">{percentage}%</span>;
    } else if (confidence >= 0.7) {
      return <span className="badge badge-warning">{percentage}%</span>;
    } else {
      return <span className="badge badge-error">{percentage}%</span>;
    }
  };

  const clearFilters = () => {
    setSelectedCategory('');
    setSelectedVendor('');
  };

  const uniqueVendors = Array.from(new Set(products.map(p => p.vendor))).sort();

  if (loading && !products.length) {
    return (
      <div className="flex justify-center items-center h-64">
        <div className="text-lg">Loading vendor products...</div>
      </div>
    );
  }

  const tabs = [
    { id: 'overview', label: 'Overview', icon: '📊' },
    { id: 'products', label: 'Products', icon: '🏢', count: products.length },
    { id: 'categories', label: 'Categories', icon: '🗂️', count: categories.length },
  ];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex justify-between items-start">
        <div>
          <h1 className="text-3xl font-bold text-white mb-2">Vendor Products</h1>
          <p className="text-gray-400">
            Security products and platforms detected in your environment
          </p>
        </div>
      </div>

      {error && (
        <div className="bg-red-900 border border-red-600 rounded-lg p-4">
          <p className="text-red-300">{error}</p>
          <button
            onClick={() => loadData()}
            className="mt-2 text-red-400 hover:text-red-300"
          >
            Retry
          </button>
        </div>
      )}

      {/* Tabs */}
      <div className="border-b border-gray-600">
        <nav className="flex space-x-8">
          {tabs.map((tab) => (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id as typeof activeTab)}
              className={`flex items-center space-x-2 py-2 px-1 border-b-2 font-medium text-sm transition-colors ${
                activeTab === tab.id
                  ? 'border-dex-blue text-dex-blue'
                  : 'border-transparent text-gray-400 hover:text-gray-300 hover:border-gray-300'
              }`}
            >
              <span>{tab.icon}</span>
              <span>{tab.label}</span>
              {tab.count !== undefined && (
                <span className="bg-gray-600 text-gray-300 rounded-full px-2 py-0.5 text-xs">
                  {tab.count}
                </span>
              )}
            </button>
          ))}
        </nav>
      </div>

      {/* Tab Content */}
      {activeTab === 'overview' && summary && (
        <div className="space-y-6">
          {/* Summary Stats */}
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
            <div className="card">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-gray-400 text-sm">Products Detected</p>
                  <p className="text-2xl font-bold text-white">
                    {summary.total_products_detected}
                  </p>
                </div>
                <div className="text-3xl">🏢</div>
              </div>
            </div>

            <div className="card">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-gray-400 text-sm">Unique Vendors</p>
                  <p className="text-2xl font-bold text-white">
                    {summary.total_vendors}
                  </p>
                </div>
                <div className="text-3xl">🏭</div>
              </div>
            </div>

            <div className="card">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-gray-400 text-sm">High Confidence</p>
                  <p className="text-2xl font-bold text-green-400">
                    {summary.confidence_distribution.high}
                  </p>
                </div>
                <div className="text-3xl">✅</div>
              </div>
            </div>

            <div className="card">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-gray-400 text-sm">Categories</p>
                  <p className="text-2xl font-bold text-blue-400">
                    {summary.top_categories.length}
                  </p>
                </div>
                <div className="text-3xl">🗂️</div>
              </div>
            </div>
          </div>

          {/* Top Categories */}
          <div className="card">
            <h3 className="text-lg font-semibold text-white mb-4">Top Product Categories</h3>
            <div className="space-y-3">
              {summary.top_categories.map((category) => (
                <div key={category.name} className="flex items-center justify-between p-3 bg-gray-800 rounded-lg">
                  <span className="text-white font-medium">{category.name}</span>
                  <span className="bg-dex-blue px-3 py-1 rounded-full text-white text-sm">
                    {category.count} products
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {activeTab === 'products' && (
        <div className="space-y-6">
          {/* Filters */}
          <div className="card">
            <h3 className="text-lg font-semibold text-white mb-4">Filter Products</h3>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div>
                <label className="block text-sm font-medium text-gray-300 mb-2">
                  Category
                </label>
                <select
                  value={selectedCategory}
                  onChange={(e) => setSelectedCategory(e.target.value)}
                  className="w-full px-3 py-2 bg-gray-800 border border-gray-600 rounded-lg text-white focus:outline-none focus:border-dex-blue"
                >
                  <option value="">All Categories</option>
                  {categories.map((cat) => (
                    <option key={cat.name} value={cat.name}>{cat.name}</option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-sm font-medium text-gray-300 mb-2">
                  Vendor
                </label>
                <select
                  value={selectedVendor}
                  onChange={(e) => setSelectedVendor(e.target.value)}
                  className="w-full px-3 py-2 bg-gray-800 border border-gray-600 rounded-lg text-white focus:outline-none focus:border-dex-blue"
                >
                  <option value="">All Vendors</option>
                  {uniqueVendors.map((vendor) => (
                    <option key={vendor} value={vendor}>{vendor}</option>
                  ))}
                </select>
              </div>

              <div className="flex items-end">
                <button
                  onClick={clearFilters}
                  className="btn-secondary w-full"
                  disabled={!selectedCategory && !selectedVendor}
                >
                  Clear Filters
                </button>
              </div>
            </div>
          </div>

          {/* Products List */}
          <div className="card">
            <h3 className="text-lg font-semibold text-white mb-4">
              Products ({products.length} found)
            </h3>
            
            {products.length === 0 ? (
              <div className="text-center py-8">
                <p className="text-gray-400">No products found with current filters</p>
              </div>
            ) : (
              <div className="space-y-4">
                {products.map((product, index) => (
                  <div key={index} className="bg-gray-800 rounded-lg p-4 border border-gray-700">
                    <div className="flex items-start justify-between mb-3">
                      <div>
                        <h4 className="text-lg font-medium text-white">{product.name}</h4>
                        <p className="text-dex-blue text-sm font-medium">{product.vendor}</p>
                      </div>
                      <div className="flex items-center space-x-2">
                        {getConfidenceBadge(product.confidence)}
                        {product.detected_in_logs && (
                          <span className="text-green-400 text-sm">🟢 Active</span>
                        )}
                      </div>
                    </div>
                    
                    <div className="flex items-center space-x-4 mb-3">
                      <span className="bg-gray-700 px-3 py-1 rounded-full text-sm text-gray-300">
                        {product.category}
                      </span>
                    </div>
                    
                    <p className="text-gray-400 text-sm mb-3">{product.description}</p>
                    
                    <div className="flex items-center justify-between text-xs text-gray-500">
                      <span>Sources: {product.sources.join(', ')}</span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {activeTab === 'categories' && (
        <div className="card">
          <h3 className="text-lg font-semibold text-white mb-4">Product Categories</h3>
          
          {categories.length === 0 ? (
            <div className="text-center py-8">
              <p className="text-gray-400">No categories available</p>
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {categories.map((category) => (
                <div key={category.name} className="bg-gray-800 rounded-lg p-4 border border-gray-700">
                  <div className="flex items-center justify-between mb-2">
                    <h4 className="text-lg font-medium text-white">{category.name}</h4>
                    <span className="bg-dex-blue px-3 py-1 rounded-full text-white text-sm">
                      {category.count}
                    </span>
                  </div>
                  <p className="text-gray-400 text-sm">{category.description}</p>
                  <button
                    onClick={() => {
                      setSelectedCategory(category.name);
                      setActiveTab('products');
                    }}
                    className="mt-3 text-dex-blue hover:text-blue-400 text-sm"
                  >
                    View products →
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
};

export default Vendors;