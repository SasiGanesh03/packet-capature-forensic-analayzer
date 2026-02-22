import React, { useState } from 'react';
import axios from 'axios';
import { ShieldAlert, User, Lock, LogIn, UserPlus, AlertCircle } from 'lucide-react';

const API_BASE = 'http://localhost:5000/api';

const Login = ({ onLogin }) => {
    const [username, setUsername] = useState('');
    const [password, setPassword] = useState('');
    const [error, setError] = useState('');
    const [isLoading, setIsLoading] = useState(false);
    const [isSignup, setIsSignup] = useState(false);

    const handleSubmit = async (e) => {
        e.preventDefault();
        setIsLoading(true);
        setError('');

        try {
            const endpoint = isSignup ? 'signup' : 'login';
            const response = await axios.post(`${API_BASE}/${endpoint}`, {
                username,
                password
            });

            const { token } = response.data;
            // Pass the token back to the App component
            onLogin(token);
        } catch (err) {
            if (err.response && err.response.data && err.response.data.error) {
                setError(err.response.data.error);
            } else {
                setError('Connection error. Is the backend running?');
            }
        } finally {
            setIsLoading(false);
        }
    };

    return (
        <div className="login-container">
            <div className="login-card">
                <div className="login-header">
                    <div className="login-logo">
                        <ShieldAlert size={48} color="var(--accent-primary)" />
                    </div>
                    <h1>PCAP Analyzer</h1>
                    <p>{isSignup ? 'New Node Registration' : 'Secure Access Gateway'}</p>
                </div>

                {error && (
                    <div className="login-error">
                        <AlertCircle size={18} />
                        <span>{error}</span>
                    </div>
                )}

                <form onSubmit={handleSubmit} className="login-form">
                    <div className="input-group">
                        <label htmlFor="username">Username</label>
                        <div className="input-with-icon">
                            <User size={18} className="input-icon" />
                            <input
                                type="text"
                                id="username"
                                placeholder="Enter your username"
                                value={username}
                                onChange={(e) => setUsername(e.target.value)}
                                required
                                autoComplete="off"
                            />
                        </div>
                    </div>

                    <div className="input-group">
                        <label htmlFor="password">Password</label>
                        <div className="input-with-icon">
                            <Lock size={18} className="input-icon" />
                            <input
                                type="password"
                                id="password"
                                placeholder="Enter your password"
                                value={password}
                                onChange={(e) => setPassword(e.target.value)}
                                required
                            />
                        </div>
                    </div>

                    <button type="submit" className="login-button" disabled={isLoading}>
                        {isLoading ? (
                            <div className="loader small-loader"></div>
                        ) : (
                            <>
                                <span>{isSignup ? 'Create Account' : 'Authenticate'}</span>
                                {isSignup ? <UserPlus size={18} /> : <LogIn size={18} />}
                            </>
                        )}
                    </button>
                </form>

                <div className="login-footer">
                    <p style={{ cursor: 'pointer', display: 'inline-block' }} onClick={() => { setIsSignup(!isSignup); setError(''); }}>
                        {isSignup ? "Already have authorization? Log in" : "Need access? Request an account"}
                    </p>
                </div>
            </div>
        </div>
    );
};

export default Login;
