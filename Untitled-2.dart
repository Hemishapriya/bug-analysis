import 'package:flutter/material.dart';

void main() {
  runApp(const MyApp());
}

class MyApp extends StatelessWidget {
  const MyApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      home: const AnimatedLoginScreen(),
    );
  }
}

class AnimatedLoginScreen extends StatefulWidget {
  const AnimatedLoginScreen({super.key});

  @override
  State<AnimatedLoginScreen> createState() => _AnimatedLoginScreenState();
}

class _AnimatedLoginScreenState extends State<AnimatedLoginScreen>
    with TickerProviderStateMixin {
  late final AnimationController _blinkController;
  late final Animation<double> _blinkAnimation;

  late final AnimationController _eyebrowController;
  late final Animation<double> _eyebrowAnimation;

  final FocusNode _passwordFocus = FocusNode();
  bool _rememberMe = false;

  @override
  void initState() {
    super.initState();

    _blinkController = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 220),
    );

    _blinkAnimation = Tween<double>(begin: 1, end: 0.1).animate(
      CurvedAnimation(parent: _blinkController, curve: Curves.easeInOut),
    );

    _eyebrowController = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 400),
    );

    _eyebrowAnimation = Tween<double>(begin: 0, end: 6).animate(
      CurvedAnimation(parent: _eyebrowController, curve: Curves.easeInOut),
    );

    _passwordFocus.addListener(() {
      if (_passwordFocus.hasFocus) {
        _eyebrowController.forward();
      } else {
        _eyebrowController.reverse();
      }
    });

    Future.doWhile(() async {
      await Future.delayed(const Duration(seconds: 3));
      if (!mounted) return false;
      await _blinkController.forward();
      await _blinkController.reverse();
      return mounted;
    });
  }

  @override
  void dispose() {
    _blinkController.dispose();
    _eyebrowController.dispose();
    _passwordFocus.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final size = MediaQuery.of(context).size;
    final formWidth = size.width * 0.9;

    return Scaffold(
      backgroundColor: const Color(0xFFE4EEF7),
      body: Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.symmetric(vertical: 40),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              SizedBox(
                height: size.height * 0.32,
                child: AnimatedBuilder(
                  animation: Listenable.merge(
                      [_blinkController, _eyebrowController]),
                  builder: (context, _) {
                    return BearAvatar(
                      blinkValue: _blinkAnimation.value,
                      eyebrowOffset: _eyebrowAnimation.value,
                    );
                  },
                ),
              ),
              const SizedBox(height: 16),
              Container(
                width: formWidth,
                decoration: BoxDecoration(
                  color: Colors.white,
                  borderRadius: BorderRadius.circular(24),
                  boxShadow: [
                    BoxShadow(
                      color: Colors.black.withOpacity(0.06),
                      blurRadius: 18,
                      offset: const Offset(0, 10),
                    ),
                  ],
                ),
                padding:
                    const EdgeInsets.symmetric(horizontal: 18, vertical: 20),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    SoftInputField(
                      label: 'Email/Username',
                      obscureText: false,
                    ),
                    const SizedBox(height: 14),
                    SoftInputField(
                      label: 'Password',
                      obscureText: true,
                      focusNode: _passwordFocus,
                    ),
                    const SizedBox(height: 10),
                    Row(
                      children: [
                        GestureDetector(
                          onTap: () {
                            setState(() {
                              _rememberMe = !_rememberMe;
                            });
                          },
                          child: Row(
                            children: [
                              Container(
                                width: 20,
                                height: 20,
                                decoration: BoxDecoration(
                                  borderRadius: BorderRadius.circular(5),
                                  border: Border.all(
                                    color: const Color(0xFF95A3B8),
                                    width: 1.4,
                                  ),
                                  color: _rememberMe
                                      ? const Color(0xFFE53935)
                                      : Colors.white,
                                ),
                                child: _rememberMe
                                    ? const Icon(
                                        Icons.check,
                                        color: Colors.white,
                                        size: 14,
                                      )
                                    : null,
                              ),
                              const SizedBox(width: 8),
                              const Text(
                                'Remember me',
                                style: TextStyle(
                                  fontSize: 14,
                                  color: Color(0xFF475569),
                                ),
                              ),
                            ],
                          ),
                        ),
                        const Spacer(),
                        GradientLoginButton(
                          onTap: () {},
                        ),
                      ],
                    )
                  ],
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class BearAvatar extends StatelessWidget {
  final double blinkValue;
  final double eyebrowOffset;

  const BearAvatar({
    super.key,
    required this.blinkValue,
    required this.eyebrowOffset,
  });

  @override
  Widget build(BuildContext context) {
    return LayoutBuilder(builder: (context, constraints) {
      final width = constraints.maxWidth * 0.7;
      final height = constraints.maxHeight;
      return Center(
        child: SizedBox(
          width: width,
          height: height,
          child: Stack(
            alignment: Alignment.center,
            children: [
              Positioned(
                top: height * 0.35,
                child: Container(
                  width: width * 1.2,
                  height: height * 0.85,
                  decoration: BoxDecoration(
                    color: const Color(0xFFF9FBFF),
                    borderRadius: BorderRadius.circular(28),
                  ),
                ),
              ),
              Container(
                width: width,
                height: width,
                decoration: BoxDecoration(
                  color: const Color(0xFFFDFEFF),
                  borderRadius: BorderRadius.circular(width),
                  boxShadow: [
                    BoxShadow(
                      color: Colors.black.withOpacity(0.05),
                      blurRadius: 20,
                      offset: const Offset(0, 10),
                    ),
                  ],
                ),
              ),
              Positioned(
                top: width * 0.05,
                left: width * 0.08,
                child: _ear(width * 0.26),
              ),
              Positioned(
                top: width * 0.05,
                right: width * 0.08,
                child: _ear(width * 0.26),
              ),
              Positioned(
                bottom: width * 0.08,
                child: Container(
                  width: width * 1.2,
                  height: width * 0.55,
                  decoration: BoxDecoration(
                    borderRadius: BorderRadius.circular(40),
                    gradient: const LinearGradient(
                      colors: [
                        Color(0xFFE53935),
                        Color(0xFFB71C1C),
                      ],
                      begin: Alignment.centerLeft,
                      end: Alignment.centerRight,
                    ),
                  ),
                ),
              ),
              Positioned(
                top: width * 0.28,
                child: _face(width, blinkValue, eyebrowOffset),
              ),
            ],
          ),
        ),
      );
    });
  }

  Widget _ear(double size) {
    return Container(
      width: size,
      height: size,
      decoration: BoxDecoration(
        color: const Color(0xFFFDFEFF),
        borderRadius: BorderRadius.circular(size),
      ),
      child: Center(
        child: Container(
          width: size * 0.6,
          height: size * 0.6,
          decoration: BoxDecoration(
            color: const Color(0xFFF38B9C),
            borderRadius: BorderRadius.circular(size),
          ),
        ),
      ),
    );
  }

  Widget _face(double width, double blink, double eyebrowOffset) {
    final eyeWidth = width * 0.13;
    final eyeHeight = width * 0.12 * blink.clamp(0.1, 1);
    final eyebrowWidth = width * 0.24;
    final eyebrowHeight = width * 0.08;
    return SizedBox(
      width: width * 0.9,
      height: width * 0.6,
      child: Stack(
        alignment: Alignment.center,
        children: [
          Positioned(
            top: width * 0.02 + eyebrowOffset,
            left: width * 0.17,
            child: Transform.rotate(
              angle: -0.15,
              child: Container(
                width: eyebrowWidth,
                height: eyebrowHeight,
                decoration: BoxDecoration(
                  color: const Color(0xFF253149),
                  borderRadius: BorderRadius.circular(40),
                ),
              ),
            ),
          ),
          Positioned(
            top: width * 0.02 + eyebrowOffset,
            right: width * 0.17,
            child: Transform.rotate(
              angle: 0.15,
              child: Container(
                width: eyebrowWidth,
                height: eyebrowHeight,
                decoration: BoxDecoration(
                  color: const Color(0xFF253149),
                  borderRadius: BorderRadius.circular(40),
                ),
              ),
            ),
          ),
          Positioned(
            top: width * 0.14,
            left: width * 0.22,
            child: Container(
              width: eyeWidth,
              height: eyeHeight,
              decoration: BoxDecoration(
                color: Colors.white,
                borderRadius: BorderRadius.circular(eyeHeight),
              ),
              child: Center(
                child: Container(
                  width: eyeWidth * 0.35,
                  height: eyeHeight * 0.7,
                  decoration: BoxDecoration(
                    color: const Color(0xFF253149),
                    borderRadius: BorderRadius.circular(eyeHeight),
                  ),
                ),
              ),
            ),
          ),
          Positioned(
            top: width * 0.14,
            right: width * 0.22,
            child: Container(
              width: eyeWidth,
              height: eyeHeight,
              decoration: BoxDecoration(
                color: Colors.white,
                borderRadius: BorderRadius.circular(eyeHeight),
              ),
              child: Center(
                child: Container(
                  width: eyeWidth * 0.35,
                  height: eyeHeight * 0.7,
                  decoration: BoxDecoration(
                    color: const Color(0xFF253149),
                    borderRadius: BorderRadius.circular(eyeHeight),
                  ),
                ),
              ),
            ),
          ),
          Positioned(
            top: width * 0.24,
            child: Container(
              width: width * 0.18,
              height: width * 0.11,
              decoration: BoxDecoration(
                color: const Color(0xFF253149),
                borderRadius: BorderRadius.circular(40),
              ),
              child: Center(
                child: Container(
                  width: width * 0.08,
                  height: width * 0.06,
                  decoration: BoxDecoration(
                    color: const Color(0xFF101827),
                    borderRadius: BorderRadius.circular(40),
                  ),
                ),
              ),
            ),
          ),
          Positioned(
            top: width * 0.32,
            child: Container(
              width: width * 0.5,
              height: width * 0.2,
              decoration: BoxDecoration(
                color: const Color(0xFF253149),
                borderRadius: BorderRadius.circular(40),
              ),
            ),
          ),
          Positioned(
            top: width * 0.335,
            child: Container(
              width: width * 0.44,
              height: width * 0.12,
              decoration: BoxDecoration(
                color: const Color(0xFFFDFEFF),
                borderRadius: BorderRadius.circular(40),
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class SoftInputField extends StatelessWidget {
  final String label;
  final bool obscureText;
  final FocusNode? focusNode;

  const SoftInputField({
    super.key,
    required this.label,
    required this.obscureText,
    this.focusNode,
  });

  @override
  Widget build(BuildContext context) {
    return Container(
      decoration: BoxDecoration(
        color: const Color(0xFFF7F9FC),
        borderRadius: BorderRadius.circular(16),
        boxShadow: [
          BoxShadow(
            color: Colors.black.withOpacity(0.03),
            blurRadius: 10,
            offset: const Offset(0, 6),
          ),
        ],
      ),
      padding: const EdgeInsets.symmetric(horizontal: 14),
      child: TextField(
        focusNode: focusNode,
        obscureText: obscureText,
        decoration: InputDecoration(
          border: InputBorder.none,
          hintText: label,
          hintStyle: const TextStyle(
            color: Color(0xFF9CA3AF),
            fontSize: 14,
          ),
        ),
        style: const TextStyle(
          color: Color(0xFF111827),
          fontSize: 15,
        ),
      ),
    );
  }
}

class GradientLoginButton extends StatelessWidget {
  final VoidCallback onTap;

  const GradientLoginButton({super.key, required this.onTap});

  @override
  Widget build(BuildContext context) {
    return GestureDetector(
      onTap: onTap,
      child: Container(
        width: 110,
        height: 42,
        decoration: BoxDecoration(
          borderRadius: BorderRadius.circular(22),
          gradient: const LinearGradient(
            colors: [
              Color(0xFFE53935),
              Color(0xFFB71C1C),
            ],
            begin: Alignment.centerLeft,
            end: Alignment.centerRight,
          ),
          boxShadow: [
            BoxShadow(
              color: const Color(0xFFE53935).withOpacity(0.4),
              blurRadius: 14,
              offset: const Offset(0, 6),
            ),
          ],
        ),
        alignment: Alignment.center,
        child: const Text(
          'Login',
          style: TextStyle(
            color: Colors.white,
            fontSize: 15,
            fontWeight: FontWeight.w600,
          ),
        ),
      ),
    );
  }
}import 'package:flutter/material.dart';

void main() {
  runApp(const MyApp());
}

class MyApp extends StatelessWidget {
  const MyApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      home: const AnimatedLoginScreen(),
    );
  }
}

class AnimatedLoginScreen extends StatefulWidget {
  const AnimatedLoginScreen({super.key});

  @override
  State<AnimatedLoginScreen> createState() => _AnimatedLoginScreenState();
}

class _AnimatedLoginScreenState extends State<AnimatedLoginScreen>
    with TickerProviderStateMixin {
  late final AnimationController _blinkController;
  late final Animation<double> _blinkAnimation;

  late final AnimationController _eyebrowController;
  late final Animation<double> _eyebrowAnimation;

  final FocusNode _passwordFocus = FocusNode();
  bool _rememberMe = false;

  @override
  void initState() {
    super.initState();

    _blinkController = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 220),
    );

    _blinkAnimation = Tween<double>(begin: 1, end: 0.1).animate(
      CurvedAnimation(parent: _blinkController, curve: Curves.easeInOut),
    );

    _eyebrowController = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 400),
    );

    _eyebrowAnimation = Tween<double>(begin: 0, end: 6).animate(
      CurvedAnimation(parent: _eyebrowController, curve: Curves.easeInOut),
    );

    _passwordFocus.addListener(() {
      if (_passwordFocus.hasFocus) {
        _eyebrowController.forward();
      } else {
        _eyebrowController.reverse();
      }
    });

    Future.doWhile(() async {
      await Future.delayed(const Duration(seconds: 3));
      if (!mounted) return false;
      await _blinkController.forward();
      await _blinkController.reverse();
      return mounted;
    });
  }

  @override
  void dispose() {
    _blinkController.dispose();
    _eyebrowController.dispose();
    _passwordFocus.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final size = MediaQuery.of(context).size;
    final formWidth = size.width * 0.9;

    return Scaffold(
      backgroundColor: const Color(0xFFE4EEF7),
      body: Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.symmetric(vertical: 40),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              SizedBox(
                height: size.height * 0.32,
                child: AnimatedBuilder(
                  animation: Listenable.merge(
                      [_blinkController, _eyebrowController]),
                  builder: (context, _) {
                    return BearAvatar(
                      blinkValue: _blinkAnimation.value,
                      eyebrowOffset: _eyebrowAnimation.value,
                    );
                  },
                ),
              ),
              const SizedBox(height: 16),
              Container(
                width: formWidth,
                decoration: BoxDecoration(
                  color: Colors.white,
                  borderRadius: BorderRadius.circular(24),
                  boxShadow: [
                    BoxShadow(
                      color: Colors.black.withOpacity(0.06),
                      blurRadius: 18,
                      offset: const Offset(0, 10),
                    ),
                  ],
                ),
                padding:
                    const EdgeInsets.symmetric(horizontal: 18, vertical: 20),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    SoftInputField(
                      label: 'Email/Username',
                      obscureText: false,
                    ),
                    const SizedBox(height: 14),
                    SoftInputField(
                      label: 'Password',
                      obscureText: true,
                      focusNode: _passwordFocus,
                    ),
                    const SizedBox(height: 10),
                    Row(
                      children: [
                        GestureDetector(
                          onTap: () {
                            setState(() {
                              _rememberMe = !_rememberMe;
                            });
                          },
                          child: Row(
                            children: [
                              Container(
                                width: 20,
                                height: 20,
                                decoration: BoxDecoration(
                                  borderRadius: BorderRadius.circular(5),
                                  border: Border.all(
                                    color: const Color(0xFF95A3B8),
                                    width: 1.4,
                                  ),
                                  color: _rememberMe
                                      ? const Color(0xFFE53935)
                                      : Colors.white,
                                ),
                                child: _rememberMe
                                    ? const Icon(
                                        Icons.check,
                                        color: Colors.white,
                                        size: 14,
                                      )
                                    : null,
                              ),
                              const SizedBox(width: 8),
                              const Text(
                                'Remember me',
                                style: TextStyle(
                                  fontSize: 14,
                                  color: Color(0xFF475569),
                                ),
                              ),
                            ],
                          ),
                        ),
                        const Spacer(),
                        GradientLoginButton(
                          onTap: () {},
                        ),
                      ],
                    )
                  ],
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class BearAvatar extends StatelessWidget {
  final double blinkValue;
  final double eyebrowOffset;

  const BearAvatar({
    super.key,
    required this.blinkValue,
    required this.eyebrowOffset,
  });

  @override
  Widget build(BuildContext context) {
    return LayoutBuilder(builder: (context, constraints) {
      final width = constraints.maxWidth * 0.7;
      final height = constraints.maxHeight;
      return Center(
        child: SizedBox(
          width: width,
          height: height,
          child: Stack(
            alignment: Alignment.center,
            children: [
              Positioned(
                top: height * 0.35,
                child: Container(
                  width: width * 1.2,
                  height: height * 0.85,
                  decoration: BoxDecoration(
                    color: const Color(0xFFF9FBFF),
                    borderRadius: BorderRadius.circular(28),
                  ),
                ),
              ),
              Container(
                width: width,
                height: width,
                decoration: BoxDecoration(
                  color: const Color(0xFFFDFEFF),
                  borderRadius: BorderRadius.circular(width),
                  boxShadow: [
                    BoxShadow(
                      color: Colors.black.withOpacity(0.05),
                      blurRadius: 20,
                      offset: const Offset(0, 10),
                    ),
                  ],
                ),
              ),
              Positioned(
                top: width * 0.05,
                left: width * 0.08,
                child: _ear(width * 0.26),
              ),
              Positioned(
                top: width * 0.05,
                right: width * 0.08,
                child: _ear(width * 0.26),
              ),
              Positioned(
                bottom: width * 0.08,
                child: Container(
                  width: width * 1.2,
                  height: width * 0.55,
                  decoration: BoxDecoration(
                    borderRadius: BorderRadius.circular(40),
                    gradient: const LinearGradient(
                      colors: [
                        Color(0xFFE53935),
                        Color(0xFFB71C1C),
                      ],
                      begin: Alignment.centerLeft,
                      end: Alignment.centerRight,
                    ),
                  ),
                ),
              ),
              Positioned(
                top: width * 0.28,
                child: _face(width, blinkValue, eyebrowOffset),
              ),
            ],
          ),
        ),
      );
    });
  }

  Widget _ear(double size) {
    return Container(
      width: size,
      height: size,
      decoration: BoxDecoration(
        color: const Color(0xFFFDFEFF),
        borderRadius: BorderRadius.circular(size),
      ),
      child: Center(
        child: Container(
          width: size * 0.6,
          height: size * 0.6,
          decoration: BoxDecoration(
            color: const Color(0xFFF38B9C),
            borderRadius: BorderRadius.circular(size),
          ),
        ),
      ),
    );
  }

  Widget _face(double width, double blink, double eyebrowOffset) {
    final eyeWidth = width * 0.13;
    final eyeHeight = width * 0.12 * blink.clamp(0.1, 1);
    final eyebrowWidth = width * 0.24;
    final eyebrowHeight = width * 0.08;
    return SizedBox(
      width: width * 0.9,
      height: width * 0.6,
      child: Stack(
        alignment: Alignment.center,
        children: [
          Positioned(
            top: width * 0.02 + eyebrowOffset,
            left: width * 0.17,
            child: Transform.rotate(
              angle: -0.15,
              child: Container(
                width: eyebrowWidth,
                height: eyebrowHeight,
                decoration: BoxDecoration(
                  color: const Color(0xFF253149),
                  borderRadius: BorderRadius.circular(40),
                ),
              ),
            ),
          ),
          Positioned(
            top: width * 0.02 + eyebrowOffset,
            right: width * 0.17,
            child: Transform.rotate(
              angle: 0.15,
              child: Container(
                width: eyebrowWidth,
                height: eyebrowHeight,
                decoration: BoxDecoration(
                  color: const Color(0xFF253149),
                  borderRadius: BorderRadius.circular(40),
                ),
              ),
            ),
          ),
          Positioned(
            top: width * 0.14,
            left: width * 0.22,
            child: Container(
              width: eyeWidth,
              height: eyeHeight,
              decoration: BoxDecoration(
                color: Colors.white,
                borderRadius: BorderRadius.circular(eyeHeight),
              ),
              child: Center(
                child: Container(
                  width: eyeWidth * 0.35,
                  height: eyeHeight * 0.7,
                  decoration: BoxDecoration(
                    color: const Color(0xFF253149),
                    borderRadius: BorderRadius.circular(eyeHeight),
                  ),
                ),
              ),
            ),
          ),
          Positioned(
            top: width * 0.14,
            right: width * 0.22,
            child: Container(
              width: eyeWidth,
              height: eyeHeight,
              decoration: BoxDecoration(
                color: Colors.white,
                borderRadius: BorderRadius.circular(eyeHeight),
              ),
              child: Center(
                child: Container(
                  width: eyeWidth * 0.35,
                  height: eyeHeight * 0.7,
                  decoration: BoxDecoration(
                    color: const Color(0xFF253149),
                    borderRadius: BorderRadius.circular(eyeHeight),
                  ),
                ),
              ),
            ),
          ),
          Positioned(
            top: width * 0.24,
            child: Container(
              width: width * 0.18,
              height: width * 0.11,
              decoration: BoxDecoration(
                color: const Color(0xFF253149),
                borderRadius: BorderRadius.circular(40),
              ),
              child: Center(
                child: Container(
                  width: width * 0.08,
                  height: width * 0.06,
                  decoration: BoxDecoration(
                    color: const Color(0xFF101827),
                    borderRadius: BorderRadius.circular(40),
                  ),
                ),
              ),
            ),
          ),
          Positioned(
            top: width * 0.32,
            child: Container(
              width: width * 0.5,
              height: width * 0.2,
              decoration: BoxDecoration(
                color: const Color(0xFF253149),
                borderRadius: BorderRadius.circular(40),
              ),
            ),
          ),
          Positioned(
            top: width * 0.335,
            child: Container(
              width: width * 0.44,
              height: width * 0.12,
              decoration: BoxDecoration(
                color: const Color(0xFFFDFEFF),
                borderRadius: BorderRadius.circular(40),
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class SoftInputField extends StatelessWidget {
  final String label;
  final bool obscureText;
  final FocusNode? focusNode;

  const SoftInputField({
    super.key,
    required this.label,
    required this.obscureText,
    this.focusNode,
  });

  @override
  Widget build(BuildContext context) {
    return Container(
      decoration: BoxDecoration(
        color: const Color(0xFFF7F9FC),
        borderRadius: BorderRadius.circular(16),
        boxShadow: [
          BoxShadow(
            color: Colors.black.withOpacity(0.03),
            blurRadius: 10,
            offset: const Offset(0, 6),
          ),
        ],
      ),
      padding: const EdgeInsets.symmetric(horizontal: 14),
      child: TextField(
        focusNode: focusNode,
        obscureText: obscureText,
        decoration: InputDecoration(
          border: InputBorder.none,
          hintText: label,
          hintStyle: const TextStyle(
            color: Color(0xFF9CA3AF),
            fontSize: 14,
          ),
        ),
        style: const TextStyle(
          color: Color(0xFF111827),
          fontSize: 15,
        ),
      ),
    );
  }
}

class GradientLoginButton extends StatelessWidget {
  final VoidCallback onTap;

  const GradientLoginButton({super.key, required this.onTap});

  @override
  Widget build(BuildContext context) {
    return GestureDetector(
      onTap: onTap,
      child: Container(
        width: 110,
        height: 42,
        decoration: BoxDecoration(
          borderRadius: BorderRadius.circular(22),
          gradient: const LinearGradient(
            colors: [
              Color(0xFFE53935),
              Color(0xFFB71C1C),
            ],
            begin: Alignment.centerLeft,
            end: Alignment.centerRight,
          ),
          boxShadow: [
            BoxShadow(
              color: const Color(0xFFE53935).withOpacity(0.4),
              blurRadius: 14,
              offset: const Offset(0, 6),
            ),
          ],
        ),
        alignment: Alignment.center,
        child: const Text(
          'Login',
          style: TextStyle(
            color: Colors.white,
            fontSize: 15,
            fontWeight: FontWeight.w600,
          ),
        ),
      ),
    );
  }
}import 'package:flutter/material.dart';

void main() {
  runApp(const MyApp());
}

class MyApp extends StatelessWidget {
  const MyApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      home: const AnimatedLoginScreen(),
    );
  }
}

class AnimatedLoginScreen extends StatefulWidget {
  const AnimatedLoginScreen({super.key});

  @override
  State<AnimatedLoginScreen> createState() => _AnimatedLoginScreenState();
}

class _AnimatedLoginScreenState extends State<AnimatedLoginScreen>
    with TickerProviderStateMixin {
  late final AnimationController _blinkController;
  late final Animation<double> _blinkAnimation;

  late final AnimationController _eyebrowController;
  late final Animation<double> _eyebrowAnimation;

  final FocusNode _passwordFocus = FocusNode();
  bool _rememberMe = false;

  @override
  void initState() {
    super.initState();

    _blinkController = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 220),
    );

    _blinkAnimation = Tween<double>(begin: 1, end: 0.1).animate(
      CurvedAnimation(parent: _blinkController, curve: Curves.easeInOut),
    );

    _eyebrowController = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 400),
    );

    _eyebrowAnimation = Tween<double>(begin: 0, end: 6).animate(
      CurvedAnimation(parent: _eyebrowController, curve: Curves.easeInOut),
    );

    _passwordFocus.addListener(() {
      if (_passwordFocus.hasFocus) {
        _eyebrowController.forward();
      } else {
        _eyebrowController.reverse();
      }
    });

    Future.doWhile(() async {
      await Future.delayed(const Duration(seconds: 3));
      if (!mounted) return false;
      await _blinkController.forward();
      await _blinkController.reverse();
      return mounted;
    });
  }

  @override
  void dispose() {
    _blinkController.dispose();
    _eyebrowController.dispose();
    _passwordFocus.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final size = MediaQuery.of(context).size;
    final formWidth = size.width * 0.9;

    return Scaffold(
      backgroundColor: const Color(0xFFE4EEF7),
      body: Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.symmetric(vertical: 40),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              SizedBox(
                height: size.height * 0.32,
                child: AnimatedBuilder(
                  animation: Listenable.merge(
                      [_blinkController, _eyebrowController]),
                  builder: (context, _) {
                    return BearAvatar(
                      blinkValue: _blinkAnimation.value,
                      eyebrowOffset: _eyebrowAnimation.value,
                    );
                  },
                ),
              ),
              const SizedBox(height: 16),
              Container(
                width: formWidth,
                decoration: BoxDecoration(
                  color: Colors.white,
                  borderRadius: BorderRadius.circular(24),
                  boxShadow: [
                    BoxShadow(
                      color: Colors.black.withOpacity(0.06),
                      blurRadius: 18,
                      offset: const Offset(0, 10),
                    ),
                  ],
                ),
                padding:
                    const EdgeInsets.symmetric(horizontal: 18, vertical: 20),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    SoftInputField(
                      label: 'Email/Username',
                      obscureText: false,
                    ),
                    const SizedBox(height: 14),
                    SoftInputField(
                      label: 'Password',
                      obscureText: true,
                      focusNode: _passwordFocus,
                    ),
                    const SizedBox(height: 10),
                    Row(
                      children: [
                        GestureDetector(
                          onTap: () {
                            setState(() {
                              _rememberMe = !_rememberMe;
                            });
                          },
                          child: Row(
                            children: [
                              Container(
                                width: 20,
                                height: 20,
                                decoration: BoxDecoration(
                                  borderRadius: BorderRadius.circular(5),
                                  border: Border.all(
                                    color: const Color(0xFF95A3B8),
                                    width: 1.4,
                                  ),
                                  color: _rememberMe
                                      ? const Color(0xFFE53935)
                                      : Colors.white,
                                ),
                                child: _rememberMe
                                    ? const Icon(
                                        Icons.check,
                                        color: Colors.white,
                                        size: 14,
                                      )
                                    : null,
                              ),
                              const SizedBox(width: 8),
                              const Text(
                                'Remember me',
                                style: TextStyle(
                                  fontSize: 14,
                                  color: Color(0xFF475569),
                                ),
                              ),
                            ],
                          ),
                        ),
                        const Spacer(),
                        GradientLoginButton(
                          onTap: () {},
                        ),
                      ],
                    )
                  ],
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class BearAvatar extends StatelessWidget {
  final double blinkValue;
  final double eyebrowOffset;

  const BearAvatar({
    super.key,
    required this.blinkValue,
    required this.eyebrowOffset,
  });

  @override
  Widget build(BuildContext context) {
    return LayoutBuilder(builder: (context, constraints) {
      final width = constraints.maxWidth * 0.7;
      final height = constraints.maxHeight;
      return Center(
        child: SizedBox(
          width: width,
          height: height,
          child: Stack(
            alignment: Alignment.center,
            children: [
              Positioned(
                top: height * 0.35,
                child: Container(
                  width: width * 1.2,
                  height: height * 0.85,
                  decoration: BoxDecoration(
                    color: const Color(0xFFF9FBFF),
                    borderRadius: BorderRadius.circular(28),
                  ),
                ),
              ),
              Container(
                width: width,
                height: width,
                decoration: BoxDecoration(
                  color: const Color(0xFFFDFEFF),
                  borderRadius: BorderRadius.circular(width),
                  boxShadow: [
                    BoxShadow(
                      color: Colors.black.withOpacity(0.05),
                      blurRadius: 20,
                      offset: const Offset(0, 10),
                    ),
                  ],
                ),
              ),
              Positioned(
                top: width * 0.05,
                left: width * 0.08,
                child: _ear(width * 0.26),
              ),
              Positioned(
                top: width * 0.05,
                right: width * 0.08,
                child: _ear(width * 0.26),
              ),
              Positioned(
                bottom: width * 0.08,
                child: Container(
                  width: width * 1.2,
                  height: width * 0.55,
                  decoration: BoxDecoration(
                    borderRadius: BorderRadius.circular(40),
                    gradient: const LinearGradient(
                      colors: [
                        Color(0xFFE53935),
                        Color(0xFFB71C1C),
                      ],
                      begin: Alignment.centerLeft,
                      end: Alignment.centerRight,
                    ),
                  ),
                ),
              ),
              Positioned(
                top: width * 0.28,
                child: _face(width, blinkValue, eyebrowOffset),
              ),
            ],
          ),
        ),
      );
    });
  }

  Widget _ear(double size) {
    return Container(
      width: size,
      height: size,
      decoration: BoxDecoration(
        color: const Color(0xFFFDFEFF),
        borderRadius: BorderRadius.circular(size),
      ),
      child: Center(
        child: Container(
          width: size * 0.6,
          height: size * 0.6,
          decoration: BoxDecoration(
            color: const Color(0xFFF38B9C),
            borderRadius: BorderRadius.circular(size),
          ),
        ),
      ),
    );
  }

  Widget _face(double width, double blink, double eyebrowOffset) {
    final eyeWidth = width * 0.13;
    final eyeHeight = width * 0.12 * blink.clamp(0.1, 1);
    final eyebrowWidth = width * 0.24;
    final eyebrowHeight = width * 0.08;
    return SizedBox(
      width: width * 0.9,
      height: width * 0.6,
      child: Stack(
        alignment: Alignment.center,
        children: [
          Positioned(
            top: width * 0.02 + eyebrowOffset,
            left: width * 0.17,
            child: Transform.rotate(
              angle: -0.15,
              child: Container(
                width: eyebrowWidth,
                height: eyebrowHeight,
                decoration: BoxDecoration(
                  color: const Color(0xFF253149),
                  borderRadius: BorderRadius.circular(40),
                ),
              ),
            ),
          ),
          Positioned(
            top: width * 0.02 + eyebrowOffset,
            right: width * 0.17,
            child: Transform.rotate(
              angle: 0.15,
              child: Container(
                width: eyebrowWidth,
                height: eyebrowHeight,
                decoration: BoxDecoration(
                  color: const Color(0xFF253149),
                  borderRadius: BorderRadius.circular(40),
                ),
              ),
            ),
          ),
          Positioned(
            top: width * 0.14,
            left: width * 0.22,
            child: Container(
              width: eyeWidth,
              height: eyeHeight,
              decoration: BoxDecoration(
                color: Colors.white,
                borderRadius: BorderRadius.circular(eyeHeight),
              ),
              child: Center(
                child: Container(
                  width: eyeWidth * 0.35,
                  height: eyeHeight * 0.7,
                  decoration: BoxDecoration(
                    color: const Color(0xFF253149),
                    borderRadius: BorderRadius.circular(eyeHeight),
                  ),
                ),
              ),
            ),
          ),
          Positioned(
            top: width * 0.14,
            right: width * 0.22,
            child: Container(
              width: eyeWidth,
              height: eyeHeight,
              decoration: BoxDecoration(
                color: Colors.white,
                borderRadius: BorderRadius.circular(eyeHeight),
              ),
              child: Center(
                child: Container(
                  width: eyeWidth * 0.35,
                  height: eyeHeight * 0.7,
                  decoration: BoxDecoration(
                    color: const Color(0xFF253149),
                    borderRadius: BorderRadius.circular(eyeHeight),
                  ),
                ),
              ),
            ),
          ),
          Positioned(
            top: width * 0.24,
            child: Container(
              width: width * 0.18,
              height: width * 0.11,
              decoration: BoxDecoration(
                color: const Color(0xFF253149),
                borderRadius: BorderRadius.circular(40),
              ),
              child: Center(
                child: Container(
                  width: width * 0.08,
                  height: width * 0.06,
                  decoration: BoxDecoration(
                    color: const Color(0xFF101827),
                    borderRadius: BorderRadius.circular(40),
                  ),
                ),
              ),
            ),
          ),
          Positioned(
            top: width * 0.32,
            child: Container(
              width: width * 0.5,
              height: width * 0.2,
              decoration: BoxDecoration(
                color: const Color(0xFF253149),
                borderRadius: BorderRadius.circular(40),
              ),
            ),
          ),
          Positioned(
            top: width * 0.335,
            child: Container(
              width: width * 0.44,
              height: width * 0.12,
              decoration: BoxDecoration(
                color: const Color(0xFFFDFEFF),
                borderRadius: BorderRadius.circular(40),
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class SoftInputField extends StatelessWidget {
  final String label;
  final bool obscureText;
  final FocusNode? focusNode;

  const SoftInputField({
    super.key,
    required this.label,
    required this.obscureText,
    this.focusNode,
  });

  @override
  Widget build(BuildContext context) {
    return Container(
      decoration: BoxDecoration(
        color: const Color(0xFFF7F9FC),
        borderRadius: BorderRadius.circular(16),
        boxShadow: [
          BoxShadow(
            color: Colors.black.withOpacity(0.03),
            blurRadius: 10,
            offset: const Offset(0, 6),
          ),
        ],
      ),
      padding: const EdgeInsets.symmetric(horizontal: 14),
      child: TextField(
        focusNode: focusNode,
        obscureText: obscureText,
        decoration: InputDecoration(
          border: InputBorder.none,
          hintText: label,
          hintStyle: const TextStyle(
            color: Color(0xFF9CA3AF),
            fontSize: 14,
          ),
        ),
        style: const TextStyle(
          color: Color(0xFF111827),
          fontSize: 15,
        ),
      ),
    );
  }
}

class GradientLoginButton extends StatelessWidget {
  final VoidCallback onTap;

  const GradientLoginButton({super.key, required this.onTap});

  @override
  Widget build(BuildContext context) {
    return GestureDetector(
      onTap: onTap,
      child: Container(
        width: 110,
        height: 42,
        decoration: BoxDecoration(
          borderRadius: BorderRadius.circular(22),
          gradient: const LinearGradient(
            colors: [
              Color(0xFFE53935),
              Color(0xFFB71C1C),
            ],
            begin: Alignment.centerLeft,
            end: Alignment.centerRight,
          ),
          boxShadow: [
            BoxShadow(
              color: const Color(0xFFE53935).withOpacity(0.4),
              blurRadius: 14,
              offset: const Offset(0, 6),
            ),
          ],
        ),
        alignment: Alignment.center,
        child: const Text(
          'Login',
          style: TextStyle(
            color: Colors.white,
            fontSize: 15,
            fontWeight: FontWeight.w600,
          ),
        ),
      ),
    );
  }
}