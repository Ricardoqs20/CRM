from django.contrib.auth.models import User
from rest_framework import serializers
from .models import (
    Person, Company, ClientPreference,
    Property, PropertyImage,
    Pipeline, Stage, PropertyLead,
    Activity, InteractionLog,
    PropertyVisit, UserProfile
)
from .crypto import (
    is_valid_cnpj_alphanumeric,
    is_valid_cpf_format,
    normalize_document_chars,
)
from .security import (
    can_access_person,
    get_accessible_leads_qs,
    get_accessible_persons_qs,
    get_organization_users_qs,
    get_permitted_owners_qs,
    get_visible_properties_for_user,
    is_same_organization,
    is_user_manager,
)


class ClientPreferenceSerializer(serializers.ModelSerializer):
    class Meta:
        model = ClientPreference
        fields = '__all__'


class PersonSerializer(serializers.ModelSerializer):
    preferences = ClientPreferenceSerializer(read_only=True)
    masked_document = serializers.CharField(read_only=True)
    masked_cpf = serializers.CharField(read_only=True)

    class Meta:
        model = Person
        fields = [
            'id', 'name', 'email', 'phone', 'secondary_phone',
            'document', 'masked_document', 'cpf', 'masked_cpf', 'profession', 'birth_date',
            'client_type', 'assigned_agent',
            'notes', 'lgpd_consent', 'lgpd_consent_at', 'lgpd_origin',
            'lgpd_legal_basis', 'lgpd_revoked_at',
            'preferences', 'created_at', 'updated_at',
        ]
        read_only_fields = ['lgpd_consent_at', 'lgpd_revoked_at', 'created_at', 'updated_at']
        extra_kwargs = {
            'document': {'write_only': True},
            'cpf': {'write_only': True},
            'phone': {'required': True, 'allow_blank': False},
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if not self.fields:
            return
        request = self.context.get('request')
        user = getattr(request, 'user', None)
        is_auth = bool(user and user.is_authenticated)
        if 'assigned_agent' in self.fields and hasattr(self.fields['assigned_agent'], 'queryset'):
            if is_auth:
                self.fields['assigned_agent'].queryset = (
                    get_organization_users_qs(user)
                    if is_user_manager(user)
                    else User.objects.filter(pk=user.pk)
                )
            else:
                self.fields['assigned_agent'].queryset = User.objects.none()

    def validate_assigned_agent(self, value):
        request = self.context.get('request')
        user = getattr(request, 'user', None)
        if value and user and user.is_authenticated:
            if not is_same_organization(user, value):
                raise serializers.ValidationError('Não é permitido atribuir contato a usuário de outra organização.')
            if not is_user_manager(user) and value != user:
                raise serializers.ValidationError('Apenas gestores podem atribuir contato a outro corretor.')
        return value

    def validate_document(self, value):
        if value is None or not str(value).strip():
            return None
        clean = normalize_document_chars(value)
        if is_valid_cpf_format(clean):
            return f"{clean[:3]}.{clean[3:6]}.{clean[6:9]}-{clean[9:]}"
        if is_valid_cnpj_alphanumeric(clean):
            return f"{clean[:2]}.{clean[2:5]}.{clean[5:8]}/{clean[8:12]}-{clean[12:]}"
        raise serializers.ValidationError('Informe um CPF (11 dígitos) ou CNPJ válido (14 caracteres).')

    def validate_cpf(self, value):
        if value is None or not str(value).strip():
            return None
        clean = normalize_document_chars(value)
        if is_valid_cpf_format(clean):
            return f"{clean[:3]}.{clean[3:6]}.{clean[6:9]}-{clean[9:]}"
        raise serializers.ValidationError('Informe um CPF válido (11 dígitos).')

    def validate(self, attrs):
        if 'document' in attrs and 'cpf' not in attrs:
            doc_val = attrs['document']
            if doc_val is None:
                attrs['cpf'] = None
            else:
                clean = normalize_document_chars(doc_val)
                attrs['cpf'] = doc_val if is_valid_cpf_format(clean) else None
        return attrs


class CompanySerializer(serializers.ModelSerializer):
    masked_cnpj = serializers.CharField(read_only=True)

    class Meta:
        model = Company
        fields = [
            'id', 'name', 'trade_name', 'cnpj', 'masked_cnpj',
            'contact_name', 'email', 'phone', 'notes', 'created_at',
        ]
        extra_kwargs = {
            'cnpj': {'write_only': True},
        }


class PropertyImageSerializer(serializers.ModelSerializer):
    class Meta:
        model = PropertyImage
        fields = '__all__'


class PropertySerializer(serializers.ModelSerializer):
    code = serializers.CharField(read_only=True)
    images = PropertyImageSerializer(many=True, read_only=True)
    property_type_display = serializers.CharField(source='get_property_type_display', read_only=True)
    transaction_type_display = serializers.CharField(source='get_transaction_type_display', read_only=True)
    status_display = serializers.CharField(source='get_status_display', read_only=True)
    captured_by_name = serializers.CharField(source='captured_by.get_full_name', read_only=True)
    owner_name = serializers.SerializerMethodField()

    class Meta:
        model = Property
        fields = [
            'id', 'code', 'title', 'description', 'observations',
            'property_type', 'property_type_display',
            'transaction_type', 'transaction_type_display',
            'status', 'status_display',
            'sale_price', 'rental_price', 'condo_fee', 'iptu',
            'building_name', 'street', 'number', 'complement',
            'neighborhood', 'city', 'state', 'cep', 'zip_code',
            'usable_area', 'total_area', 'bedrooms', 'suites',
            'bathrooms', 'parking_spaces', 'floor',
            'pets_allowed', 'gourmet_balcony', 'pool', 'gym',
            'elevator', 'morning_sun', 'sun_position', 'furnished',
            'extra_features', 'external_features',
            'owner', 'owner_name', 'captured_by', 'captured_by_name', 'share_with_team',
            'is_exclusive', 'exclusivity_start', 'exclusivity_end',
            'agreed_commission_rate', 'share_owner_contact', 'key_location',
            'images', 'created_at', 'updated_at',
        ]
        read_only_fields = ['code', 'created_at', 'updated_at']

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        user = self._get_request_user()
        if not self.fields:
            return
        is_auth = bool(user and user.is_authenticated)
        if 'owner' in self.fields and hasattr(self.fields['owner'], 'queryset'):
            self.fields['owner'].queryset = (
                get_permitted_owners_qs(user) if is_auth else Person.objects.none()
            )
        if 'captured_by' in self.fields and hasattr(self.fields['captured_by'], 'queryset'):
            if is_auth:
                self.fields['captured_by'].queryset = (
                    get_organization_users_qs(user) if is_user_manager(user) else User.objects.filter(pk=user.pk)
                )
            else:
                self.fields['captured_by'].queryset = User.objects.none()

    def _get_request_user(self):
        request = self.context.get('request')
        if request is None:
            return None
        if not hasattr(self, '_cached_request_user'):
            self._cached_request_user = getattr(request, 'user', None)
        return self._cached_request_user

    def _is_request_user_manager(self) -> bool:
        user = self._get_request_user()
        if not (user and user.is_authenticated):
            return False
        if not hasattr(self, '_cached_is_manager'):
            self._cached_is_manager = bool(is_user_manager(user))
        return self._cached_is_manager

    def _can_view_owner(self, instance):
        user = self._get_request_user()
        if not (user and user.is_authenticated):
            return False
        cache = getattr(self, '_owner_access_cache', None)
        if cache is None:
            cache = {}
            self._owner_access_cache = cache
        cache_key = instance.pk if instance.pk is not None else id(instance)
        if cache_key not in cache:
            cache[cache_key] = bool(
                self._is_request_user_manager()
                or (instance.captured_by_id is not None and instance.captured_by_id == user.id)
            )
        return cache[cache_key]

    def _can_view_commission(self, instance) -> bool:
        user = self._get_request_user()
        if not (user and user.is_authenticated):
            return False
        return bool(instance.captured_by_id == user.id or self._is_request_user_manager())

    def get_owner_name(self, obj):
        if not self._can_view_owner(obj):
            return None
        return obj.owner.name if obj.owner else None

    def to_representation(self, instance):
        allowed_owner = self._can_view_owner(instance)
        allowed_commission = self._can_view_commission(instance)
        data = super().to_representation(instance)
        if not allowed_owner:
            data['owner'] = None
            data['owner_name'] = None
        if not allowed_commission:
            data['agreed_commission_rate'] = None
        return data

    def validate_owner(self, value):
        request = self.context.get('request')
        user = getattr(request, 'user', None)
        if value and user and user.is_authenticated:
            if not is_same_organization(user, value):
                raise serializers.ValidationError('Não é permitido vincular proprietário de outra organização.')
            if not is_user_manager(user) and not get_permitted_owners_qs(user).filter(pk=value.pk).exists():
                raise serializers.ValidationError('Você não tem permissão para vincular este contato como proprietário.')
        return value

    def validate_captured_by(self, value):
        request = self.context.get('request')
        user = getattr(request, 'user', None)
        if value and user and user.is_authenticated:
            if not is_same_organization(user, value):
                raise serializers.ValidationError('Não é permitido definir captador de outra organização.')
            if not is_user_manager(user) and value != user:
                raise serializers.ValidationError('Apenas gestores podem definir outro captador.')
        return value


class StageSerializer(serializers.ModelSerializer):
    leads_count = serializers.SerializerMethodField()

    class Meta:
        model = Stage
        fields = '__all__'

    def get_leads_count(self, obj):
        user = getattr(self.context.get('request'), 'user', None)
        if not (user and user.is_authenticated):
            return 0
        return get_accessible_leads_qs(user).filter(stage=obj).count()


class PipelineSerializer(serializers.ModelSerializer):
    stages = StageSerializer(many=True, read_only=True)

    class Meta:
        model = Pipeline
        fields = '__all__'


class PropertyLeadSerializer(serializers.ModelSerializer):
    client_name = serializers.CharField(source='client.name', read_only=True)
    client_phone = serializers.CharField(source='client.phone', read_only=True)
    stage_name = serializers.CharField(source='stage.name', read_only=True)
    transaction_type_display = serializers.CharField(source='get_transaction_type_display', read_only=True)
    property_type_display = serializers.CharField(source='get_property_type_display', read_only=True)
    origin_display = serializers.CharField(source='get_origin_display', read_only=True)
    agent_name = serializers.CharField(source='agent.get_full_name', read_only=True)
    is_followup_overdue = serializers.BooleanField(read_only=True)
    interested_properties_details = serializers.SerializerMethodField()

    class Meta:
        model = PropertyLead
        fields = [
            'id', 'title', 'client', 'client_name', 'client_phone',
            'pipeline', 'stage', 'stage_name', 'agent', 'agent_name',
            'transaction_type', 'transaction_type_display',
            'property_type', 'property_type_display',
            'budget', 'closed_value', 'commission_rate', 'closed_property', 'closing_notes', 'preferred_location',
            'interested_properties', 'interested_properties_details',
            'origin', 'origin_display', 'status', 'lost_reason', 'notes',
            'last_contact_at', 'closed_at', 'is_followup_overdue',
            'created_at', 'updated_at',
        ]
        read_only_fields = ['closed_property', 'created_at', 'updated_at']

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if not self.fields:
            return
        user = self._get_request_user()
        is_auth = bool(user and user.is_authenticated)
        if 'client' in self.fields and hasattr(self.fields['client'], 'queryset'):
            self.fields['client'].queryset = (
                get_accessible_persons_qs(user) if is_auth else Person.objects.none()
            )
        if 'agent' in self.fields and hasattr(self.fields['agent'], 'queryset'):
            if is_auth:
                self.fields['agent'].queryset = (
                    get_organization_users_qs(user) if is_user_manager(user) else User.objects.filter(pk=user.pk)
                )
            else:
                self.fields['agent'].queryset = User.objects.none()
        if 'interested_properties' in self.fields:
            interested_field = self.fields['interested_properties']
            visible_properties_qs = (
                get_visible_properties_for_user(user) if is_auth else Property.objects.none()
            )
            if hasattr(interested_field, 'child_relation') and hasattr(interested_field.child_relation, 'queryset'):
                interested_field.child_relation.queryset = visible_properties_qs
            elif hasattr(interested_field, 'queryset'):
                interested_field.queryset = visible_properties_qs

    def _get_request_user(self):
        request = self.context.get('request')
        if request is None:
            return None
        if not hasattr(self, '_cached_request_user'):
            self._cached_request_user = getattr(request, 'user', None)
        return self._cached_request_user

    def _get_visible_properties_qs(self):
        user = self._get_request_user()
        if not (user and user.is_authenticated):
            return Property.objects.none()
        return get_visible_properties_for_user(user)

    def _get_property_detail_serializer(self):
        if not hasattr(self, '_cached_property_detail_serializer'):
            self._cached_property_detail_serializer = PropertySerializer(context=self.context)
        return self._cached_property_detail_serializer

    def _get_visible_properties_for_lead(self, obj):
        user = self._get_request_user()
        if not (user and user.is_authenticated) or obj is None or obj.pk is None:
            return []

        prefetched = getattr(obj, '_prefetched_objects_cache', {})
        if self.context.get('visible_properties_prefetched') and 'interested_properties' in prefetched:
            return list(prefetched['interested_properties'])

        cache = getattr(self, '_lead_visible_props_cache', None)
        if cache is None:
            cache = {}
            self._lead_visible_props_cache = cache
        if obj.pk not in cache:
            cache[obj.pk] = list(
                obj.interested_properties.filter(
                    pk__in=self._get_visible_properties_qs().values('pk')
                )
                .select_related('owner', 'captured_by')
                .prefetch_related('images')
            )
        return cache[obj.pk]

    def get_interested_properties_details(self, obj):
        visible_props = self._get_visible_properties_for_lead(obj)
        if not visible_props:
            return []
        detail_serializer = self._get_property_detail_serializer()
        return [detail_serializer.to_representation(prop) for prop in visible_props]

    def to_representation(self, instance):
        data = super().to_representation(instance)
        if 'interested_properties' in data:
            user = self._get_request_user()
            if not (user and user.is_authenticated):
                data['interested_properties'] = []
            elif not (
                self.context.get('visible_properties_prefetched')
                and 'interested_properties' in getattr(instance, '_prefetched_objects_cache', {})
            ):
                data['interested_properties'] = [
                    prop.pk for prop in self._get_visible_properties_for_lead(instance)
                ]
        return data

    def validate_interested_properties(self, value):
        if not value:
            return value
        user = self._get_request_user()
        if not (user and user.is_authenticated):
            raise serializers.ValidationError(
                'Você não tem permissão para vincular um ou mais imóveis selecionados.'
            )
        prop_ids = [prop.pk if hasattr(prop, 'pk') else prop for prop in value]
        visible_ids = set(
            self._get_visible_properties_qs()
            .filter(pk__in=prop_ids)
            .values_list('pk', flat=True)
        )
        if any(pid not in visible_ids for pid in prop_ids):
            raise serializers.ValidationError(
                'Você não tem permissão para vincular um ou mais imóveis selecionados.'
            )
        return value

    def validate_client(self, value):
        request = self.context.get('request')
        user = getattr(request, 'user', None)
        if value and user and user.is_authenticated:
            if not is_same_organization(user, value):
                raise serializers.ValidationError('Não é permitido vincular contato de outra organização.')
            if not is_user_manager(user) and not can_access_person(user, value):
                raise serializers.ValidationError('Você não tem permissão para vincular este contato.')
        return value

    def validate_agent(self, value):
        request = self.context.get('request')
        user = getattr(request, 'user', None)
        if value and user and user.is_authenticated:
            if not is_same_organization(user, value):
                raise serializers.ValidationError('Não é permitido transferir lead para usuário de outra organização.')
            if not is_user_manager(user) and value != user:
                raise serializers.ValidationError('Apenas gestores podem transferir leads para outro corretor.')
        return value

    def validate(self, attrs):
        pipeline = attrs.get('pipeline') or getattr(self.instance, 'pipeline', None)
        stage = attrs.get('stage') or getattr(self.instance, 'stage', None)

        if pipeline and stage and stage.pipeline_id != pipeline.id:
            raise serializers.ValidationError({
                'stage': 'A etapa selecionada não pertence ao funil deste lead.'
            })

        if stage and stage.stage_type == 'lost':
            stage_changed = (
                self.instance is None
                or (attrs.get('stage') is not None and attrs['stage'].pk != self.instance.stage_id)
            )
            if 'lost_reason' in attrs:
                lost_reason = attrs.get('lost_reason') or ''
            elif stage_changed:
                lost_reason = ''
            else:
                lost_reason = getattr(self.instance, 'lost_reason', '') or ''

            if attrs.get('stage') is not None and not lost_reason.strip():
                raise serializers.ValidationError({'lost_reason': 'Informe o motivo da perda.'})
            if self.instance is None and not lost_reason.strip():
                raise serializers.ValidationError({'lost_reason': 'Informe o motivo da perda.'})
            if 'lost_reason' in attrs and not lost_reason.strip():
                raise serializers.ValidationError({'lost_reason': 'Informe o motivo da perda.'})

        return attrs


class ActivitySerializer(serializers.ModelSerializer):
    activity_type_display = serializers.CharField(source='get_activity_type_display', read_only=True)
    assigned_to_name = serializers.CharField(source='assigned_to.get_full_name', read_only=True)

    class Meta:
        model = Activity
        fields = '__all__'


class InteractionLogSerializer(serializers.ModelSerializer):
    action_type_display = serializers.CharField(source='get_action_type_display', read_only=True)
    user_name = serializers.CharField(source='user.get_full_name', read_only=True)

    class Meta:
        model = InteractionLog
        fields = '__all__'


class PropertyVisitSerializer(serializers.ModelSerializer):
    client_name = serializers.CharField(source='lead.client.name', read_only=True)
    property_code = serializers.CharField(source='visit_property.code', read_only=True)
    property_title = serializers.CharField(source='visit_property.title', read_only=True)
    status_display = serializers.CharField(source='get_status_display', read_only=True)

    class Meta:
        model = PropertyVisit
        fields = '__all__'
