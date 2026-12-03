import re
import secrets
from xml.sax.saxutils import escape as xml_escape

from django.contrib.auth import login
from django.contrib.auth.models import User
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError as DjangoValidationError
from django.core.validators import validate_email
from django.db import transaction
from django.http import HttpResponse
from django.shortcuts import redirect, render
from django.templatetags.static import static
from django.urls import reverse

from core.models import Organization, UserProfile
from core.security import log_security_event, rate_limit, safe_json_dumps
from payments.models import Subscription
from payments.plans import (
    ACCOUNT_AGENCY,
    PLAN_AGENCY_ANNUAL,
    PLAN_AGENCY_MONTHLY,
    PLAN_INDIVIDUAL_ANNUAL,
    PLAN_INDIVIDUAL_MONTHLY,
    VALID_PLAN_CODES,
    build_whatsapp_support_url,
    get_plan_catalog,
    get_plan_spec,
    get_support_whatsapp_digits,
)


def _generate_unique_username(email: str) -> str:
    """Gera username único derivado do e-mail dentro do limite de 150 caracteres."""
    local_part = (email.split('@', 1)[0] or 'corretor').lower()
    cleaned = re.sub(r'[^a-z0-9._+-]+', '_', local_part).strip('_.-+') or 'corretor'
    base = cleaned[:130]
    candidate = base
    while User.objects.filter(username__iexact=candidate).exists():
        candidate = f'{base}_{secrets.token_hex(3)}'[:150]
    return candidate


def _split_full_name(full_name: str) -> tuple[str, str]:
    parts = [p for p in str(full_name or '').strip().split() if p]
    if not parts:
        return '', ''
    first_name = parts[0][:150]
    last_name = ' '.join(parts[1:])[:150] if len(parts) > 1 else ''
    return first_name, last_name


def landing_page_view(request):
    """
    Landing page pública comercial na rota raiz ('/'), otimizada para SEO e conversão.
    Usuários autenticados são redirecionados diretamente para o Dashboard.
    """
    if getattr(request, 'user', None) is not None and request.user.is_authenticated:
        return redirect('dashboard')

    catalog = get_plan_catalog()
    plans_public = {code: spec.to_public_dict() for code, spec in catalog.items()}

    canonical_url = request.build_absolute_uri(reverse('landing_page'))
    og_image_url = request.build_absolute_uri(static('img/logo-imobicrm.png'))

    hero_whatsapp_url = build_whatsapp_support_url(
        'Olá! Quero conhecer o ImobiCRM e entender qual plano é ideal para minha operação imobiliária.'
    )
    enterprise_whatsapp_url = build_whatsapp_support_url(
        'Olá! Gostaria de contratar o plano ImobiCRM Enterprise (31+ corretores) para minha imobiliária.'
    )
    footer_whatsapp_url = build_whatsapp_support_url(
        'Olá! Tenho uma dúvida sobre o ImobiCRM.'
    )

    offers_ld = []
    for code in (
        PLAN_INDIVIDUAL_MONTHLY,
        PLAN_INDIVIDUAL_ANNUAL,
        PLAN_AGENCY_MONTHLY,
        PLAN_AGENCY_ANNUAL,
    ):
        spec = catalog[code]
        offers_ld.append({
            '@type': 'Offer',
            'name': spec.name,
            'price': f'{spec.price:.2f}',
            'priceCurrency': 'BRL',
            'availability': 'https://schema.org/InStock',
            'url': f"{canonical_url.rstrip('/')}{reverse('crm_register')}?plan={spec.code}",
        })

    json_ld_payload = {
        '@context': 'https://schema.org',
        '@type': 'SoftwareApplication',
        'name': 'ImobiCRM',
        'applicationCategory': 'BusinessApplication',
        'operatingSystem': 'Web, PWA',
        'url': canonical_url,
        'image': og_image_url,
        'inLanguage': 'pt-BR',
        'description': (
            'CRM imobiliário completo com funil Kanban, confirmação de venda fechada e VGV em tempo real, '
            'gestão de imóveis com código automático e feed XML para portais, além de controle de equipe para até 30 corretores.'
        ),
        'offers': offers_ld,
    }

    return render(
        request,
        'landing/index.html',
        {
            'plans': plans_public,
            'canonical_url': canonical_url,
            'og_image_url': og_image_url,
            'hero_whatsapp_url': hero_whatsapp_url,
            'enterprise_whatsapp_url': enterprise_whatsapp_url,
            'footer_whatsapp_url': footer_whatsapp_url,
            'support_whatsapp_number': get_support_whatsapp_digits(),
            'json_ld_str': safe_json_dumps(json_ld_payload),
        },
    )


def robots_txt_view(request):
    """Arquivo /robots.txt permitindo indexação da Landing Page e bloqueando rotas internas do CRM."""
    sitemap_url = request.build_absolute_uri(reverse('sitemap_xml'))
    lines = [
        'User-agent: *',
        'Allow: /',
        'Disallow: /admin/',
        'Disallow: /api/',
        'Disallow: /payments/',
        'Disallow: /dashboard/',
        'Disallow: /funil/',
        'Disallow: /properties/',
        'Disallow: /contatos/',
        'Disallow: /visits/',
        'Disallow: /tasks/',
        'Disallow: /relatorios/',
        'Disallow: /imobiliaria/',
        'Disallow: /conta/',
        f'Sitemap: {sitemap_url}',
        '',
    ]
    return HttpResponse('\n'.join(lines), content_type='text/plain; charset=utf-8')


def sitemap_xml_view(request):
    """Arquivo /sitemap.xml listando as URLs públicas indexáveis do ImobiCRM."""
    landing_url = xml_escape(request.build_absolute_uri(reverse('landing_page')))
    privacy_url = xml_escape(request.build_absolute_uri(reverse('privacy_policy')))
    xml_body = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        '  <url>\n'
        f'    <loc>{landing_url}</loc>\n'
        '    <changefreq>weekly</changefreq>\n'
        '    <priority>1.0</priority>\n'
        '  </url>\n'
        '  <url>\n'
        f'    <loc>{privacy_url}</loc>\n'
        '    <changefreq>monthly</changefreq>\n'
        '    <priority>0.3</priority>\n'
        '  </url>\n'
        '</urlset>\n'
    )
    return HttpResponse(xml_body, content_type='application/xml; charset=utf-8')


@rate_limit('register_post', 10, 60, methods=('POST',), scope='ip')
def crm_register_view(request):
    """
    Cadastro self-serve conectado ao plano escolhido:
    - Usuário já autenticado redireciona direto para /payments/checkout/?plan=<plan_code> (ou dashboard se sem plano).
    - Novo titular cria User + Organization (owner, is_staff=False, is_superuser=False) + Subscription pendente
      e redireciona imediatamente para /payments/checkout/?plan=<plan_code>.
    """
    raw_plan = (request.POST.get('plan') or request.GET.get('plan') or '').strip().lower()
    if getattr(request, 'user', None) is not None and request.user.is_authenticated:
        if raw_plan in VALID_PLAN_CODES:
            return redirect(f"{reverse('payments:checkout')}?plan={raw_plan}")
        return redirect('dashboard')

    resolved_code = raw_plan if raw_plan in VALID_PLAN_CODES else PLAN_INDIVIDUAL_MONTHLY
    selected_plan = get_plan_spec(resolved_code)
    catalog = get_plan_catalog()
    plans_public = {code: spec.to_public_dict() for code, spec in catalog.items()}

    errors: list[str] = []
    form_values = {
        'full_name': '',
        'email': '',
        'organization_name': '',
        'phone': '',
        'plan': selected_plan.code,
    }

    if request.method == 'POST':
        full_name = (request.POST.get('full_name') or '').strip()
        email = (request.POST.get('email') or '').strip().lower()
        organization_name = (request.POST.get('organization_name') or '').strip()
        phone = (request.POST.get('phone') or '').strip()[:30]
        password = request.POST.get('password') or ''
        password_confirm = request.POST.get('password_confirm') or ''

        form_values = {
            'full_name': full_name,
            'email': email,
            'organization_name': organization_name,
            'phone': phone,
            'plan': selected_plan.code,
        }

        if not full_name:
            errors.append('Informe seu nome completo.')

        if not email:
            errors.append('Informe seu endereço de e-mail.')
        else:
            try:
                validate_email(email)
            except DjangoValidationError:
                errors.append('Informe um endereço de e-mail válido.')
            else:
                if User.objects.filter(email__iexact=email).exists():
                    errors.append('Já existe uma conta cadastrada com este e-mail. Faça login para continuar.')

        if selected_plan.account_type == ACCOUNT_AGENCY and not organization_name:
            errors.append('Informe o nome da imobiliária para configurar sua conta.')

        if not password:
            errors.append('Crie uma senha de acesso.')
        elif password != password_confirm:
            errors.append('As senhas digitadas não conferem.')
        else:
            temp_user = User(
                username=_generate_unique_username(email or 'usuario'),
                email=email,
                first_name=full_name.split()[0][:150] if full_name else '',
            )
            try:
                validate_password(password, user=temp_user)
            except DjangoValidationError as exc:
                errors.extend(exc.messages)

        if not errors:
            org_name_final = (organization_name or full_name or 'Minha Conta ImobiCRM')[:150]
            first_name, last_name = _split_full_name(full_name)

            with transaction.atomic():
                username = _generate_unique_username(email)
                user = User.objects.create_user(
                    username=username,
                    email=email,
                    password=password,
                    first_name=first_name,
                    last_name=last_name,
                    is_staff=False,
                    is_superuser=False,
                    is_active=True,
                )
                org = Organization.objects.create(
                    name=org_name_final,
                    account_type=selected_plan.account_type,
                    owner=user,
                    max_active_users=selected_plan.seat_limit,
                    is_active=True,
                )
                UserProfile.objects.create(
                    user=user,
                    organization=org,
                    role='owner',
                    phone=phone,
                    is_approved=True,
                    must_change_password=False,
                )
                Subscription.objects.create(
                    user=user,
                    organization=org,
                    status=Subscription.STATUS_PENDING,
                    plan_code=selected_plan.code,
                    billing_cycle=selected_plan.billing_cycle,
                    plan_type=Subscription.PLAN_MONTHLY_CARD,
                    auto_renew=True,
                    cancel_at_period_end=False,
                )

            log_security_event(
                action='login_success',
                target=user.username,
                details=(
                    f'Auto-cadastro self-serve concluído (organization_id={org.id}, '
                    f'account_type={org.account_type}, plan={selected_plan.code}).'
                ),
                user=user,
                request=request,
            )
            login(request, user, backend='django.contrib.auth.backends.ModelBackend')
            return redirect(f"{reverse('payments:checkout')}?plan={selected_plan.code}")

    return render(
        request,
        'auth/register.html',
        {
            'selected_plan': selected_plan.to_public_dict(),
            'plans': plans_public,
            'plan_choices': [plans_public[c] for c in VALID_PLAN_CODES],
            'errors': errors,
            'form_values': form_values,
            'support_whatsapp_url': build_whatsapp_support_url(
                'Olá! Preciso de ajuda para concluir meu cadastro no ImobiCRM.'
            ),
        },
        status=400 if errors else 200,
    )
