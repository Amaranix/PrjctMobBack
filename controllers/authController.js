const User = require('../models/User');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const { sendVerificationEmail, sendPasswordResetEmail } = require('../utils/emailService');

// Fonction pour générer un token JWT
const generateToken = (id) => {
  return jwt.sign({ id }, process.env.JWT_SECRET, {
    expiresIn: '30d' // Le token expire dans 30 jours
  });
};

// @desc    Inscription d'un nouvel utilisateur
// @route   POST /api/auth/register
// @access  Public
exports.register = async (req, res) => {
  try {
    const { username, email, password } = req.body;

    // Vérifier si l'utilisateur existe déjà
    const userExists = await User.findOne({ 
      $or: [{ email }, { username }] 
    });

    if (userExists) {
      return res.status(400).json({ 
        success: false,
        message: 'Cet email ou nom d\'utilisateur existe déjà.' 
      });
    }

    // Générer un token de vérification
    const verificationToken = crypto.randomBytes(32).toString('hex');

    // Créer l'utilisateur
    const user = await User.create({
      username,
      email,
      password, // Le mot de passe sera hashé automatiquement (voir modèle User)
      verificationToken
    });

    // Envoyer l'email de vérification
    try {
      await sendVerificationEmail(user.email, user.username, verificationToken);
    } catch (emailError) {
      console.error('Erreur envoi email:', emailError);
      // On continue même si l'email échoue
    }
    
    // Générer le token JWT
    const token = generateToken(user._id);

    res.status(201).json({
      success: true,
      message: 'Inscription réussie ! Veuillez vérifier votre email.',
      data: {
        token,
        user: {
          id: user._id,
          username: user.username,
          email: user.email,
          role: user.role,
          profilePhoto: user.profilePhoto,
          isVerified: user.isVerified
        }
      }
    });
  } catch (error) {
    console.error('Erreur inscription:', error);
    res.status(500).json({ 
      success: false,
      message: 'Erreur lors de l\'inscription.',
      error: error.message 
    });
  }
};

// @desc    Connexion d'un utilisateur
// @route   POST /api/auth/login
// @access  Public
exports.login = async (req, res) => {
  try {
    const { email, password } = req.body;

    // Vérifier que l'email et le mot de passe sont fournis
    if (!email || !password) {
      return res.status(400).json({ 
        success: false,
        message: 'Veuillez fournir un email et un mot de passe.' 
      });
    }

    // Trouver l'utilisateur avec le mot de passe
    const user = await User.findOne({ email }).select('+password');

    if (!user) {
      return res.status(401).json({ 
        success: false,
        message: 'Email ou mot de passe incorrect.' 
      });
    }

    // Vérifier le mot de passe
    const isPasswordCorrect = await user.comparePassword(password);

    if (!isPasswordCorrect) {
      return res.status(401).json({ 
        success: false,
        message: 'Email ou mot de passe incorrect.' 
      });
    }

    // Vérifier si l'email a été vérifié
    if (!user.isVerified) {
      return res.status(403).json({ 
        success: false,
        message: 'Veuillez vérifier votre email avant de vous connecter.' 
      });
    }

    // Générer le token JWT
    const token = generateToken(user._id);

    res.status(200).json({
      success: true,
      message: 'Connexion réussie !',
      data: {
        token,
        user: {
          id: user._id,
          username: user.username,
          email: user.email,
          role: user.role,
          profilePhoto: user.profilePhoto,
          isVerified: user.isVerified
        }
      }
    });
  } catch (error) {
    console.error('Erreur connexion:', error);
    res.status(500).json({ 
      success: false,
      message: 'Erreur lors de la connexion.',
      error: error.message 
    });
  }
};

// @desc    Vérification de l'email
// @route   GET /api/auth/verify/:token
// @access  Public
exports.verifyEmail = async (req, res) => {
  try {
    const { token } = req.params;

    // Trouver l'utilisateur avec ce token
    const user = await User.findOne({ verificationToken: token });

    if (!user) {
      return res.status(400).json({ 
        success: false,
        message: 'Token de vérification invalide.' 
      });
    }

    // Marquer l'utilisateur comme vérifié
    user.isVerified = true;
    user.verificationToken = undefined;
    await user.save();

    res.status(200).json({
      success: true,
      message: 'Email vérifié avec succès !'
    });
  } catch (error) {
    console.error('Erreur vérification email:', error);
    res.status(500).json({ 
      success: false,
      message: 'Erreur lors de la vérification.',
      error: error.message 
    });
  }
};

// @desc    Demande de réinitialisation du mot de passe
// @route   POST /api/auth/forgot-password
// @access  Public
exports.forgotPassword = async (req, res) => {
  try {
    const { email } = req.body;

    const user = await User.findOne({ email });

    if (!user) {
      return res.status(404).json({ 
        success: false,
        message: 'Aucun utilisateur avec cet email.' 
      });
    }

    // Générer un token de réinitialisation
    const resetToken = crypto.randomBytes(32).toString('hex');
    user.resetPasswordToken = resetToken;
    user.resetPasswordExpires = Date.now() + 3600000; // 1 heure
    await user.save();

    // Envoyer l'email de réinitialisation
    try {
      await sendPasswordResetEmail(user.email, user.username, resetToken);
    } catch (emailError) {
      console.error('Erreur envoi email:', emailError);
      return res.status(500).json({ 
        success: false,
        message: 'Erreur lors de l\'envoi de l\'email.' 
      });
    }

    res.status(200).json({
      success: true,
      message: 'Un email de réinitialisation a été envoyé.'
    });
  } catch (error) {
    console.error('Erreur mot de passe oublié:', error);
    res.status(500).json({ 
      success: false,
      message: 'Erreur lors de la demande.',
      error: error.message 
    });
  }
};

// @desc    Afficher la page de réinitialisation de mot de passe (GET)
// @route   GET /api/auth/reset-password/:token
// @access  Public
exports.showResetPasswordPage = async (req, res) => {
  try {
    const { token } = req.params;
    
    // Vérifier si le token est valide
    const user = await User.findOne({
      resetPasswordToken: token,
      resetPasswordExpires: { $gt: Date.now() }
    });

    if (!user) {
      return res.send(`
        <!DOCTYPE html>
        <html>
        <head>
          <meta charset="UTF-8">
          <meta name="viewport" content="width=device-width, initial-scale=1.0">
          <title>Token invalide</title>
          <style>
            body {
              font-family: Arial, sans-serif;
              display: flex;
              justify-content: center;
              align-items: center;
              min-height: 100vh;
              margin: 0;
              background-color: #f4f4f4;
            }
            .container {
              background: white;
              padding: 40px;
              border-radius: 10px;
              box-shadow: 0 2px 10px rgba(0,0,0,0.1);
              text-align: center;
              max-width: 400px;
            }
            .error {
              color: #f44336;
              font-size: 18px;
            }
          </style>
        </head>
        <body>
          <div class="container">
            <h1 class="error">Token invalide ou expiré</h1>
            <p>Le lien de réinitialisation est invalide ou a expiré. Veuillez faire une nouvelle demande.</p>
          </div>
        </body>
        </html>
      `);
    }

    // Afficher la page de réinitialisation
    const baseUrl = process.env.BASE_URL || 'http://10.158.87.189:5000';
    res.send(`
      <!DOCTYPE html>
      <html>
      <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Réinitialisation du mot de passe</title>
        <style>
          * {
            box-sizing: border-box;
          }
          body {
            font-family: Arial, sans-serif;
            display: flex;
            justify-content: center;
            align-items: center;
            min-height: 100vh;
            margin: 0;
            background-color: #f4f4f4;
            padding: 20px;
          }
          .container {
            background: white;
            padding: 40px;
            border-radius: 10px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            max-width: 400px;
            width: 100%;
          }
          h1 {
            color: #333;
            margin-bottom: 10px;
            text-align: center;
          }
          .subtitle {
            color: #666;
            text-align: center;
            margin-bottom: 30px;
          }
          .form-group {
            margin-bottom: 20px;
          }
          label {
            display: block;
            margin-bottom: 8px;
            color: #333;
            font-weight: 600;
          }
          input {
            width: 100%;
            padding: 12px;
            border: 1px solid #ddd;
            border-radius: 6px;
            font-size: 16px;
          }
          input:focus {
            outline: none;
            border-color: #007AFF;
          }
          button {
            width: 100%;
            padding: 14px;
            background-color: #007AFF;
            color: white;
            border: none;
            border-radius: 6px;
            font-size: 16px;
            font-weight: 600;
            cursor: pointer;
            margin-top: 10px;
          }
          button:hover {
            background-color: #0056b3;
          }
          button:disabled {
            background-color: #ccc;
            cursor: not-allowed;
          }
          .error {
            color: #f44336;
            margin-top: 10px;
            font-size: 14px;
            display: none;
          }
          .success {
            color: #4CAF50;
            margin-top: 10px;
            font-size: 14px;
            display: none;
          }
        </style>
      </head>
      <body>
        <div class="container">
          <h1>Réinitialiser le mot de passe</h1>
          <p class="subtitle">Veuillez entrer votre nouveau mot de passe</p>
          <form id="resetForm">
            <div class="form-group">
              <label for="password">Nouveau mot de passe</label>
              <input type="password" id="password" name="password" required minlength="6" placeholder="Au moins 6 caractères">
            </div>
            <div class="form-group">
              <label for="confirmPassword">Confirmer le mot de passe</label>
              <input type="password" id="confirmPassword" name="confirmPassword" required minlength="6" placeholder="Répétez le mot de passe">
            </div>
            <div class="error" id="errorMsg"></div>
            <div class="success" id="successMsg"></div>
            <button type="submit" id="submitBtn">Réinitialiser</button>
          </form>
        </div>
        <script>
          document.getElementById('resetForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            const password = document.getElementById('password').value;
            const confirmPassword = document.getElementById('confirmPassword').value;
            const errorMsg = document.getElementById('errorMsg');
            const successMsg = document.getElementById('successMsg');
            const submitBtn = document.getElementById('submitBtn');

            errorMsg.style.display = 'none';
            successMsg.style.display = 'none';

            if (password !== confirmPassword) {
              errorMsg.textContent = 'Les mots de passe ne correspondent pas';
              errorMsg.style.display = 'block';
              return;
            }

            if (password.length < 6) {
              errorMsg.textContent = 'Le mot de passe doit contenir au moins 6 caractères';
              errorMsg.style.display = 'block';
              return;
            }

            submitBtn.disabled = true;
            submitBtn.textContent = 'Chargement...';

            try {
              const response = await fetch('${baseUrl}/api/auth/reset-password/${token}', {
                method: 'POST',
                headers: {
                  'Content-Type': 'application/json',
                },
                body: JSON.stringify({ password })
              });

              const data = await response.json();

              if (data.success) {
                successMsg.textContent = data.message || 'Mot de passe réinitialisé avec succès !';
                successMsg.style.display = 'block';
                document.getElementById('resetForm').reset();
                setTimeout(() => {
                  window.close();
                }, 2000);
              } else {
                errorMsg.textContent = data.message || 'Une erreur est survenue';
                errorMsg.style.display = 'block';
              }
            } catch (error) {
              errorMsg.textContent = 'Erreur de connexion. Veuillez réessayer.';
              errorMsg.style.display = 'block';
            } finally {
              submitBtn.disabled = false;
              submitBtn.textContent = 'Réinitialiser';
            }
          });
        </script>
      </body>
      </html>
    `);
  } catch (error) {
    console.error('Erreur affichage page réinitialisation:', error);
    res.status(500).send(`
      <!DOCTYPE html>
      <html>
      <head>
        <meta charset="UTF-8">
        <title>Erreur</title>
        <style>
          body {
            font-family: Arial, sans-serif;
            display: flex;
            justify-content: center;
            align-items: center;
            min-height: 100vh;
            margin: 0;
            background-color: #f4f4f4;
          }
          .container {
            background: white;
            padding: 40px;
            border-radius: 10px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            text-align: center;
          }
        </style>
      </head>
      <body>
        <div class="container">
          <h1>Erreur</h1>
          <p>Une erreur est survenue. Veuillez réessayer plus tard.</p>
        </div>
      </body>
      </html>
    `);
  }
};

// @desc    Réinitialisation du mot de passe
// @route   POST /api/auth/reset-password/:token
// @access  Public
exports.resetPassword = async (req, res) => {
  try {
    const { token } = req.params;
    const { password } = req.body;

    // Trouver l'utilisateur avec ce token et vérifier qu'il n'a pas expiré
    const user = await User.findOne({
      resetPasswordToken: token,
      resetPasswordExpires: { $gt: Date.now() }
    });

    if (!user) {
      return res.status(400).json({ 
        success: false,
        message: 'Token invalide ou expiré.' 
      });
    }

    // Mettre à jour le mot de passe
    user.password = password;
    user.resetPasswordToken = undefined;
    user.resetPasswordExpires = undefined;
    await user.save();

    res.status(200).json({
      success: true,
      message: 'Mot de passe réinitialisé avec succès !'
    });
  } catch (error) {
    console.error('Erreur réinitialisation:', error);
    res.status(500).json({ 
      success: false,
      message: 'Erreur lors de la réinitialisation.',
      error: error.message 
    });
  }
};

// @desc    Obtenir l'utilisateur connecté
// @route   GET /api/auth/me
// @access  Private
exports.getMe = async (req, res) => {
  try {
    const user = await User.findById(req.user.id).select('-password');
    
    res.status(200).json({
      success: true,
      data: user
    });
  } catch (error) {
    console.error('Erreur get me:', error);
    res.status(500).json({ 
      success: false,
      message: 'Erreur lors de la récupération du profil.',
      error: error.message 
    });
  }
};